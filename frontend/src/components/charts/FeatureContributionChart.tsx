import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell, CartesianGrid, ReferenceLine } from 'recharts';

interface Contribution {
  feature: string;
  value: unknown;
  contribution: number;
  description: string;
}

export function FeatureContributionChart({
  contributions,
  height = 230,
}: {
  contributions: Contribution[];
  height?: number;
}) {
  if (!contributions || contributions.length === 0) {
    return (
      <p className="text-xs text-ink-lightMuted dark:text-ink-muted py-8 text-center">
        No feature weights available
      </p>
    );
  }

  // Sort by absolute magnitude so highest-impact features lead at the top
  const data = [...contributions]
    .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
    .slice(0, 6)
    .map((c) => ({
      name: c.feature.replace(/^token:/, '').replace(/_/g, ' '),
      weight: Number((c.contribution * 100).toFixed(1)),
    }));

  return (
    <div role="img" aria-label={`Top feature weights chart showing ${data.map((d) => `${d.name}: ${d.weight}%`).join(', ')}`}>
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data} layout="vertical" margin={{ top: 5, right: 20, left: 10, bottom: 5 }}>
          <CartesianGrid strokeDasharray="3 3" opacity={0.12} vertical={false} />
          <XAxis type="number" tick={{ fontSize: 10, fontFamily: 'JetBrains Mono' }} unit="%" />
          <YAxis type="category" dataKey="name" width={115} tick={{ fontSize: 10, fontFamily: 'JetBrains Mono' }} />
          <ReferenceLine x={0} stroke="#7a8296" strokeWidth={1} />
          <Tooltip formatter={(v: number) => [`${v}%`, 'Attribution']} />
          <Bar dataKey="weight" radius={[0, 4, 4, 0]}>
            {data.map((entry, idx) => (
              <Cell key={idx} fill={entry.weight >= 0 ? '#D55E00' : '#0072B2'} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
