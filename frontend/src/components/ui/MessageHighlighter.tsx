interface Phrase {
  text: string;
  reason: string;
  severity: string;
  startIndex: number;
  endIndex: number;
}

export function MessageHighlighter({ text, suspiciousPhrases }: { text: string; suspiciousPhrases: Phrase[] }) {
  if (!suspiciousPhrases.length) {
    return (
      <div className="p-4 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border text-sm leading-relaxed">
        {text}
      </div>
    );
  }

  let highlighted: Array<{ str: string; match?: Phrase }> = [{ str: text }];
  for (const phrase of suspiciousPhrases) {
    if (!phrase.text) continue;
    const next: typeof highlighted = [];
    for (const seg of highlighted) {
      if (seg.match) {
        next.push(seg);
        continue;
      }
      const idx = seg.str.toLowerCase().indexOf(phrase.text.toLowerCase());
      if (idx === -1) {
        next.push(seg);
      } else {
        if (idx > 0) next.push({ str: seg.str.slice(0, idx) });
        next.push({ str: seg.str.slice(idx, idx + phrase.text.length), match: phrase });
        if (idx + phrase.text.length < seg.str.length) {
          next.push({ str: seg.str.slice(idx + phrase.text.length) });
        }
      }
    }
    highlighted = next;
  }

  return (
    <div className="p-4 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border text-sm leading-relaxed font-mono">
      {highlighted.map((seg, i) =>
        seg.match ? (
          <mark
            key={i}
            title={seg.match.reason}
            className="px-1 py-0.5 rounded-xs bg-risk-phishing/15 dark:bg-risk-phishingDark/20 text-risk-phishing dark:text-risk-phishingDark border border-risk-phishing/30"
          >
            {seg.str}
          </mark>
        ) : (
          <span key={i}>{seg.str}</span>
        )
      )}
    </div>
  );
}

export function SuspiciousPhraseLegend({ phrases }: { phrases: Phrase[] }) {
  if (!phrases.length) return null;
  return (
    <div className="flex flex-wrap gap-2 text-xs">
      {phrases.map((p, i) => (
        <span key={i} className="px-2 py-1 rounded-xs bg-ink-lightRaised dark:bg-ink-raised border font-mono">
          {p.text}
        </span>
      ))}
    </div>
  );
}
