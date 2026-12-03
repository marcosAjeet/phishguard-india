import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell, CartesianGrid } from 'recharts';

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

  const data = contributions.slice(0, 6).map((c) => ({
    name: c.feature.replace(/^token:/, ''),
    weight: Number((c.contribution * 100).toFixed(1)),
  }));

  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} layout="vertical" margin={{ top: 5, right: 16, left: 10, bottom: 5 }}>
        <CartesianGrid strokeDasharray="3 3" opacity={0.12} vertical={false} />
        <XAxis type="number" tick={{ fontSize: 10, fontFamily: 'JetBrains Mono' }} />
        <YAxis type="category" dataKey="name" width={105} tick={{ fontSize: 10, fontFamily: 'JetBrains Mono' }} />
        <Tooltip formatter={(v: number) => [`${v}%`, 'Weight']} />
        <Bar dataKey="weight" radius={[0, 4, 4, 0]}>
          {data.map((entry, idx) => (
            <Cell key={idx} fill={entry.weight >= 0 ? '#2563eb' : '#16a34a'} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
