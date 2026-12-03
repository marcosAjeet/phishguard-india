import { useQuery } from '@tanstack/react-query';
import { BarChart3, TrendingUp, Shield } from 'lucide-react';
import { api } from '../services/api';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell, AreaChart, Area } from 'recharts';
import { LoadingOverlay } from '../components/ui/LoadingSpinner';
import { format } from 'date-fns';

interface StatsData {
  total_analyses: number;
  verdict_distribution: Record<string, number>;
  scam_type_distribution: Record<string, number>;
  analyses_over_time: Array<{ date: string; total: number; phishing: number; suspicious: number; safe: number }>;
  top_impersonated_brands: Array<{ brand: string; count: number }>;
  average_processing_time_ms: number;
}

const VERDICT_COLORS = { safe: '#16a34a', suspicious: '#d97706', phishing: '#dc2626' };

export function AnalyticsPage() {
  const { data, isLoading } = useQuery<StatsData>({
    queryKey: ['stats', 30],
    queryFn: () => api.getStats(30),
    staleTime: 60 * 1000,
  });

  if (isLoading) return <LoadingOverlay message="Loading analytics..." />;

  const stats = data || { total_analyses: 0, verdict_distribution: {}, scam_type_distribution: {}, analyses_over_time: [], top_impersonated_brands: [], average_processing_time_ms: 0 };
  const verdictData = Object.entries(stats.verdict_distribution).map(([v, count]) => ({ name: v.charAt(0).toUpperCase() + v.slice(1), value: count, color: VERDICT_COLORS[v as keyof typeof VERDICT_COLORS] || '#7a8296' }));
  const scamTypeData = Object.entries(stats.scam_type_distribution).map(([t, count]) => ({ name: t.replace(/_/g, ' '), value: count }));
  const timeSeriesData = stats.analyses_over_time.map((d) => ({ date: d.date, Phishing: d.phishing, Suspicious: d.suspicious, Safe: d.safe }));
  const brandData = stats.top_impersonated_brands;

  return (
    <div className="space-y-6 animate-in">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-medium tracking-tight">Analytics</h1>
          <p className="text-sm text-ink-lightSecondary dark:text-ink-secondary mt-1">30-day scan volume, verdict proportions, and targeted brands</p>
        </div>
        <span className="text-xs font-mono tabular-nums text-ink-lightMuted">Average latency: {stats.average_processing_time_ms ? `${stats.average_processing_time_ms.toFixed(1)}ms` : '<25ms'}</span>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard title="Total scans" value={stats.total_analyses.toLocaleString()} caption="Past 30 days" />
        <StatCard title="Phishing" value={(stats.verdict_distribution.phishing || 0).toLocaleString()} caption="High-confidence detections" tone="danger" />
        <StatCard title="Suspicious" value={(stats.verdict_distribution.suspicious || 0).toLocaleString()} caption="Heuristic anomalies" tone="warning" />
        <StatCard title="Safe" value={(stats.verdict_distribution.safe || 0).toLocaleString()} caption="Verified benign" tone="safe" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="card lg:col-span-2">
          <div className="card-header">
            <div className="flex items-center gap-2"><TrendingUp className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Analyses over time</h3></div>
            <span className="text-xs font-mono text-ink-lightMuted">30d</span>
          </div>
          <div className="card-body">
            <ResponsiveContainer width="100%" height={300}>
              <AreaChart data={timeSeriesData} margin={{ top: 10, right: 16, left: 0, bottom: 10 }}>
                <CartesianGrid strokeDasharray="3 3" opacity={0.12} />
                <XAxis dataKey="date" tickFormatter={(v) => { try { return format(new Date(v), 'MMM d'); } catch { return v; } }} tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }} />
                <YAxis tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }} />
                <Tooltip />
                <Area type="monotone" dataKey="Phishing" stroke="#dc2626" fill="#dc2626" fillOpacity={0.18} />
                <Area type="monotone" dataKey="Suspicious" stroke="#d97706" fill="#d97706" fillOpacity={0.18} />
                <Area type="monotone" dataKey="Safe" stroke="#16a34a" fill="#16a34a" fillOpacity={0.18} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header"><h3 className="text-sm font-medium">Verdict share</h3></div>
          <div className="card-body">
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie data={verdictData} cx="50%" cy="50%" innerRadius={60} outerRadius={90} paddingAngle={2} dataKey="value" nameKey="name" label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}>
                  {verdictData.map((entry, idx) => <Cell key={idx} fill={entry.color} />)}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card lg:col-span-2">
          <div className="card-header"><div className="flex items-center gap-2"><BarChart3 className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Scam vectors</h3></div></div>
          <div className="card-body">
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={scamTypeData} layout="vertical" margin={{ top: 8, right: 20, left: 10, bottom: 8 }}>
                <CartesianGrid strokeDasharray="3 3" opacity={0.12} vertical={false} />
                <XAxis type="number" tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }} />
                <YAxis type="category" dataKey="name" width={140} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="value" radius={[0, 4, 4, 0]} fill="#2563eb" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header"><div className="flex items-center gap-2"><Shield className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Targeted brands</h3></div></div>
          <div className="card-body">
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={brandData} layout="vertical" margin={{ top: 8, right: 20, left: 10, bottom: 8 }}>
                <CartesianGrid strokeDasharray="3 3" opacity={0.12} vertical={false} />
                <XAxis type="number" tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }} />
                <YAxis type="category" dataKey="brand" width={110} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="count" radius={[0, 4, 4, 0]} fill="#64748b" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}

function StatCard({ title, value, caption, tone = 'default' }: { title: string; value: string; caption: string; tone?: 'default' | 'safe' | 'warning' | 'danger' }) {
  const colors = {
    default: 'text-ink-lightText dark:text-ink-text',
    safe: 'text-risk-safe dark:text-risk-safeDark',
    warning: 'text-risk-suspicious dark:text-risk-suspiciousDark',
    danger: 'text-risk-phishing dark:text-risk-phishingDark',
  };
  return (
    <div className="card p-5 space-y-2">
      <span className="text-xs text-ink-lightSecondary dark:text-ink-secondary block">{title}</span>
      <span className={`text-3xl font-medium tabular-nums tracking-tight block ${colors[tone]}`}>{value}</span>
      <span className="text-xs text-ink-lightMuted dark:text-ink-muted block">{caption}</span>
    </div>
  );
}

export default AnalyticsPage;
