import fs from "node:fs";
import path from "node:path";
import Layout from "@/components/Layout";
import MermaidDiagram from "@/components/MermaidDiagram";

const FALLBACK = `flowchart TD
  user([Operator]) --> sup[Supervisor]
  sup -->|investigate| orch[Orchestrator]
  orch --> recon[Recon]
  orch --> attacker[Attacker]
  attacker --> judge[Judge]
  judge --> doc[Documentor]
  doc --> evalAgent[Eval]
`;

function readFirstMermaidFence(): string {
  // ARCHITECTURE.md sits at the repo root (..). When deployed in Docker
  // (slice 9) the file is COPYed alongside; if missing, fall back gracefully.
  const candidates = [
    path.join(process.cwd(), "..", "ARCHITECTURE.md"),
    path.join(process.cwd(), "ARCHITECTURE.md"),
  ];
  for (const p of candidates) {
    try {
      const content = fs.readFileSync(p, "utf-8");
      const match = content.match(/```mermaid\s*\n([\s\S]*?)```/);
      if (match) return match[1].trim();
    } catch {
      // try next candidate
    }
  }
  return FALLBACK;
}

export default async function ArchitecturePage() {
  const source = readFirstMermaidFence();
  return (
    <Layout>
      <header className="mb-4">
        <h1 className="text-xl font-semibold">Architecture</h1>
        <p className="text-sm text-gray-500">
          Mermaid diagram extracted from <code>ARCHITECTURE.md</code>. Slice 9
          may serve a richer rendering pipeline.
        </p>
      </header>
      <section className="rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-4">
        <MermaidDiagram source={source} />
      </section>
    </Layout>
  );
}
