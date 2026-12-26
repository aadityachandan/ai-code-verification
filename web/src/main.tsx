import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { FindingPage } from "./FindingPage";
import { ProjectPage } from "./ProjectPage";
import { Projects } from "./Projects";
import "./style.css";

function App() {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const changed = () => { setHash(location.hash); scrollTo(0, 0); };
    addEventListener("hashchange", changed);
    return () => removeEventListener("hashchange", changed);
  }, []);
  const [, page, id] = hash.split("/");
  if (page === "projects" && id) return <ProjectPage key={id} id={id} />;
  if (page === "findings" && id) return <FindingPage key={id} id={id} />;
  return <Projects />;
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
