import { useEffect, useState } from "react";
import { ScanPage } from "./ScanPage";
import { ScansPage } from "./ScansPage";

export function App() {
  const [hash, setHash] = useState(window.location.hash);
  useEffect(() => {
    const onChange = () => setHash(window.location.hash);
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  const match = /^#\/scans\/([^/]+)$/.exec(hash);
  return (
    <main>
      <header><a href="#/">Mini Gauntlet</a> <small>cloud posture scanner</small></header>
      {match ? <ScanPage key={match[1]} id={decodeURIComponent(match[1])} /> : <ScansPage />}
    </main>
  );
}
