// Fetch wrapper handed to the x402 client by the signer. The client calls
// this for the initial request and for the payment retry. Every 402 response
// is validated against the approved intent here, before the client sees it
// and before any payment payload is signed. There is no separate probe, so a
// server cannot show one price to a probe and charge another on the paying
// request (probe-then-pay TOCTOU).
//
// state.paymentAttempted flips true only when a request actually carries a
// payment header. Any failure before that point is provably pre-settlement,
// which is what lets the gateway release its daily-cap reservation safely.
import { validatePaymentRequiredHeader } from "./policy.mjs";

export function createValidatingFetch({ intent, amountBase, fetchImpl = fetch }) {
  const state = { paymentAttempted: false, lastChecks: null };

  async function validatingFetch(input, init) {
    const request = new Request(input, init);
    const hasPaymentHeader =
      request.headers.has("payment-signature") || request.headers.has("x-payment");
    if (hasPaymentHeader) state.paymentAttempted = true;
    const response = await fetchImpl(request);
    if (response.status === 402) {
      const check = validatePaymentRequiredHeader(
        response.headers.get("payment-required"), intent, amountBase,
      );
      if (!check.ok) {
        throw new Error(`${check.reason}: ${check.detail}`);
      }
      state.lastChecks = {
        network: check.accept.network,
        scheme: check.accept.scheme,
        asset: check.accept.asset,
        payTo: check.accept.payTo,
        amount: check.accept.amount,
      };
      return response;
    }
    if (!hasPaymentHeader) {
      // Free data must never look like a completed payment.
      throw new Error(`UNEXPECTED_PREPAYMENT_STATUS: ${response.status}`);
    }
    return response;
  }

  return { validatingFetch, state };
}
