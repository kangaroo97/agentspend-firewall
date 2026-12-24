// Signer-side budget and permit ledger.
//
// Gateway state alone is not the last line of defense. The signer keeps its
// own UTC-day spent/reserved totals and burned permit IDs, guarded by an
// exclusive lock file because each payment runs in a fresh signer process.
// A permit is burned and its amount reserved in the same critical section,
// before the payer secret is read. Preflight failure releases the amount
// but never un-burns the permit. Payment-phase failure or success counts
// as spent. A crash while reserved leaves the reservation counting against
// the cap: fail closed, never double-spend.
import fs from "node:fs";
import { DAILY_CAP_BASE } from "./policy.mjs";

const todayUtc = () => new Date().toISOString().slice(0, 10);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function emptyState() {
  return {
    day: todayUtc(),
    spentTodayBase: "0",
    reservations: {},
    usedPermitIds: [],
  };
}

function loadState(path) {
  let state = emptyState();
  if (fs.existsSync(path)) {
    const raw = JSON.parse(fs.readFileSync(path, "utf8"));
    state = {
      day: typeof raw.day === "string" ? raw.day : todayUtc(),
      spentTodayBase:
        typeof raw.spentTodayBase === "string" && /^\d+$/.test(raw.spentTodayBase)
          ? raw.spentTodayBase : "0",
      reservations:
        raw.reservations && typeof raw.reservations === "object" ? raw.reservations : {},
      usedPermitIds: Array.isArray(raw.usedPermitIds) ? raw.usedPermitIds : [],
    };
  }
  if (state.day !== todayUtc()) {
    // New UTC day resets spent. Live reservations keep counting until
    // settled; burned permit IDs are kept because permits live 60 seconds
    // and pruning is a storage concern, not a safety one.
    state.day = todayUtc();
    state.spentTodayBase = "0";
  }
  return state;
}

function saveState(path, state) {
  const tmp = `${path}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, path);
  try { fs.chmodSync(path, 0o600); } catch { /* best effort on odd filesystems */ }
}

function reservedBase(state) {
  return Object.values(state.reservations).reduce(
    (sum, r) => sum + BigInt(r.amountBase), 0n);
}

async function withLock(path, fn) {
  const lockPath = `${path}.lock`;
  const deadline = Date.now() + 10_000;
  let fd = null;
  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, "wx", 0o600);
    } catch (e) {
      if (e.code !== "EEXIST") throw e;
      // A lock older than 30 seconds belongs to a crashed signer; its
      // reservation is already persisted, so removing the lock is safe.
      try {
        if (Date.now() - fs.statSync(lockPath).mtimeMs > 30_000) {
          fs.rmSync(lockPath, { force: true });
          continue;
        }
      } catch { /* lock vanished; retry */ }
      if (Date.now() > deadline) {
        return { ok: false, reason: "SIGNER_STATE_LOCKED" };
      }
      await sleep(50);
    }
  }
  try {
    return await fn();
  } finally {
    try { fs.closeSync(fd); } catch { /* already closed */ }
    fs.rmSync(lockPath, { force: true });
  }
}

// Burns the permit and reserves the amount atomically. Returns
// { ok:true } or { ok:false, reason } with PERMIT_REPLAY,
// SIGNER_DAILY_CAP_EXCEEDED, or SIGNER_STATE_LOCKED.
export async function reservePermit(path, permitId, amountBase) {
  return withLock(path, () => {
    const state = loadState(path);
    if (state.usedPermitIds.includes(permitId)) {
      return { ok: false, reason: "PERMIT_REPLAY" };
    }
    const spent = BigInt(state.spentTodayBase);
    if (spent + reservedBase(state) + amountBase > DAILY_CAP_BASE) {
      // Burn the permit anyway: a cap-denied permit must not be retried
      // in a loop probing for budget.
      state.usedPermitIds.push(permitId);
      saveState(path, state);
      return { ok: false, reason: "SIGNER_DAILY_CAP_EXCEEDED" };
    }
    state.usedPermitIds.push(permitId);
    state.reservations[permitId] = {
      amountBase: amountBase.toString(),
      day: state.day,
      ts: new Date().toISOString(),
    };
    saveState(path, state);
    return { ok: true };
  });
}

// outcome "spent": settlement happened or cannot be ruled out.
// outcome "released": signer proved no payment header was sent.
export async function settlePermit(path, permitId, outcome) {
  return withLock(path, () => {
    const state = loadState(path);
    const reservation = state.reservations[permitId];
    if (!reservation) return { ok: true, alreadySettled: true };
    delete state.reservations[permitId];
    if (outcome === "spent" && reservation.day === state.day) {
      state.spentTodayBase =
        (BigInt(state.spentTodayBase) + BigInt(reservation.amountBase)).toString();
    }
    saveState(path, state);
    return { ok: true };
  });
}

export function signerStateSummary(path) {
  const state = loadState(path);
  return {
    day: state.day,
    spentTodayBase: state.spentTodayBase,
    reservedBase: reservedBase(state).toString(),
    usedPermitCount: state.usedPermitIds.length,
    openReservations: Object.keys(state.reservations).length,
  };
}
