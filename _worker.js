import worker from "./worker/worker.js";

// Pages entry point. Environment variables are passed through unchanged:
// worker/worker.js parses an optional ":port" suffix on PROXYIP itself,
// so nothing is stripped here.
export default {
  fetch(request, env, ctx) {
    return worker.fetch(request, env, ctx);
  },
};
