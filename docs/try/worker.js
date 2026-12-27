// Runs aiverify in Pyodide, away from the page, so that the page stays usable and a program that
// never ends can be stopped by ending this worker.
import { loadPyodide } from "./pyodide/pyodide.mjs";  // served with the page, see tools/docs_hooks.py

const ready = (async () => {
  const [py, archive] = await Promise.all([
    loadPyodide({ indexURL: new URL("pyodide/", import.meta.url).href }),
    fetch("aiverify.zip").then((r) => {
      if (!r.ok) throw new Error("The scanner could not be downloaded (" + r.status + ")");
      return r.arrayBuffer();
    }),
  ]);
  py.unpackArchive(archive, "zip", { extractDir: "/aiverify" });
  py.runPython("import sys; sys.path.insert(0, '/aiverify')");
  const api = py.pyimport("aiverify.browser");
  api.cut_off();
  return api;
})();

ready.then(() => postMessage({ ready: true }), (e) => postMessage({ failed: String(e.message || e) }));

onmessage = async ({ data }) => {
  const api = await ready;
  try {
    postMessage({ id: data.id, result: JSON.parse(api[data.name](...data.args)) });
  } catch (e) {
    postMessage({ id: data.id, error: String(e.message || e).trim().split("\n").pop() });
  }
};
