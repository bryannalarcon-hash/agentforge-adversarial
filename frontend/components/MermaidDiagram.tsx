"use client";

import { useEffect, useId, useRef, useState } from "react";

/**
 * Renders a Mermaid diagram from a source string. Browser-only because
 * mermaid's `render()` requires a DOM. Lazy-imports mermaid to keep the
 * page bundle small.
 */
export default function MermaidDiagram({ source }: { source: string }) {
  const id = useId().replace(/[^a-zA-Z0-9_-]/g, "_");
  const ref = useRef<HTMLDivElement>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const mermaid = (await import("mermaid")).default;
        mermaid.initialize({ startOnLoad: false, theme: "default", securityLevel: "strict" });
        const { svg } = await mermaid.render(`mmd-${id}`, source);
        if (!cancelled && ref.current) ref.current.innerHTML = svg;
      } catch (e) {
        setErr(`mermaid render failed: ${(e as Error).message}`);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [id, source]);

  if (err) return <pre className="text-xs text-red-600">{err}</pre>;
  return <div ref={ref} className="overflow-auto" />;
}
