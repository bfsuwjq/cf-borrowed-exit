import worker from "./worker/worker.js";

// Pages entry point (v2, local only, NOT deployed). Environment
// variables are passed through unchanged: worker/worker.js parses an
// optional ":port" suffix on PROXYIP itself, so nothing is stripped
// here.
export default {
  fetch(request, env, ctx) {
    return worker.fetch(request, env, ctx);
  },
};
