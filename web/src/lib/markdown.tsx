import Link from "next/link";
import { Fragment } from "react";

// shortcut: renders only the subset the legal pages use (#, ##, "- " lists, **bold**, [text](/path), paragraphs).
// Content is our own static text, and it becomes React elements, never raw HTML. Use a real parser if that changes.

function inline(text: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  const re = /\*\*(.+?)\*\*|\[(.+?)\]\((\/[^)\s]*|mailto:[^)\s]+)\)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    out.push(text.slice(last, m.index));
    if (m[1]) out.push(<strong key={m.index} className="font-semibold text-foreground">{m[1]}</strong>);
    else
      out.push(
        m[3].startsWith("/") ? (
          <Link key={m.index} href={m[3]} className="text-primary underline underline-offset-4">{m[2]}</Link>
        ) : (
          <a key={m.index} href={m[3]} className="text-primary underline underline-offset-4">{m[2]}</a>
        ),
      );
    last = re.lastIndex;
  }
  out.push(text.slice(last));
  return out;
}

export function Markdown({ source }: { source: string }) {
  const blocks = source.trim().split(/\n\s*\n/);
  return (
    <>
      {blocks.map((block, i) => {
        const lines = block.split("\n");
        if (block.startsWith("# ")) return <h1 key={i} className="text-2xl font-semibold tracking-tight">{inline(block.slice(2))}</h1>;
        if (block.startsWith("## ")) return <h2 key={i} className="mt-8 text-lg font-semibold">{inline(block.slice(3))}</h2>;
        if (lines.every((l) => l.startsWith("- "))) {
          return (
            <ul key={i} className="mt-3 list-disc space-y-1.5 pl-6">
              {lines.map((l, j) => <li key={j}>{inline(l.slice(2))}</li>)}
            </ul>
          );
        }
        // a bold lead-in line followed by bullets
        if (lines.length > 1 && lines.slice(1).every((l) => l.startsWith("- "))) {
          return (
            <Fragment key={i}>
              <p className="mt-4">{inline(lines[0])}</p>
              <ul className="mt-2 list-disc space-y-1.5 pl-6">
                {lines.slice(1).map((l, j) => <li key={j}>{inline(l.slice(2))}</li>)}
              </ul>
            </Fragment>
          );
        }
        return (
          <p key={i} className="mt-4">
            {lines.map((l, j) => <Fragment key={j}>{j > 0 && <br />}{inline(l)}</Fragment>)}
          </p>
        );
      })}
    </>
  );
}
