import { useQuery } from '@tanstack/react-query';
import { BarChart3, TrendingUp, Shield, AlertCircle, RefreshCw } from 'lucide-react';
import { api, getApiErrorMessage } from '../services/api';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  Cell, LineChart, Line, LabelList, Legend,
} from 'recharts';
import { LoadingOverlay } from '../components/ui/LoadingSpinner';
import { format, parseISO, isValid } from 'date-fns';

interface StatsData {
  total_analyses: number;
  verdict_distribution: Record<string, number>;
  scam_type_distribution: Record<string, number>;
  analyses_over_time: Array<{ date: string; total: number; phishing: number; suspicious: number; safe: number }>;
  top_impersonated_brands: Array<{ brand: string; count: number }>;
  average_processing_time_ms: number;
}

// Colorblind-safe Okabe-Ito palette (survives deuteranopia/protanopia & grayscale)
const CVD_VERDICT_COLORS: Record<string, string> = {
  Safe: '#0072B2',       // Blue
  Suspicious: '#E69F00', // Amber
  Phishing: '#D55E00',   // Vermilion
};

export function formatDayTick(v: unknown): string {
  const s = String(v ?? '');
  try {
    const parsed = parseISO(s);
    if (isValid(parsed)) return format(parsed, 'MMM d');
    return s;
  } catch {
    return s;
  }
}

export function AnalyticsPage() {
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery<StatsData>({
    queryKey: ['stats', 30],
    queryFn: () => api.getStats(30),
    staleTime: 60 * 1000,
  });

  if (isLoading) return <LoadingOverlay message="Loading analytics..." />;

  if (isError) {
    return (
      <div className="space-y-6 animate-in">
        <div>
          <h1 className="text-2xl sm:text-3xl font-medium tracking-tight">Analytics</h1>
          <p className="text-sm text-ink-lightSecondary dark:text-ink-secondary mt-1">
            30-day scan volume, verdict breakdown, and targeted brands
          </p>
        </div>
        <div className="card p-8 border-risk-phishing/30 flex flex-col items-center justify-center gap-3 text-center" role="alert">
          <AlertCircle className="w-6 h-6 text-risk-phishing dark:text-risk-phishingDark" strokeWidth={1.5} aria-hidden="true" />
          <div className="space-y-1">
            <h2 className="text-sm font-medium">Failed to load analytics</h2>
            <p className="text-xs font-mono text-ink-lightSecondary dark:text-ink-secondary">
              {getApiErrorMessage(error, 'Unable to reach analytics endpoint')}
            </p>
          </div>
          <button
            type="button"
            onClick={() => refetch()}
            disabled={isFetching}
            className="btn-outline h-8 px-3 text-xs"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? 'animate-spin' : ''}`} strokeWidth={1.5} aria-hidden="true" />
            <span>Retry</span>
          </button>
        </div>
      </div>
    );
  }

  const stats = data || {
    total_analyses: 0,
    verdict_distribution: {},
    scam_type_distribution: {},
    analyses_over_time: [],
    top_impersonated_brands: [],
    average_processing_time_ms: 0,
  };

  // Sorted horizontal bars outperform angle-based pie charts for comparing counts
  const verdictData = Object.entries(stats.verdict_distribution)
    .map(([v, count]) => ({
      name: v.charAt(0).toUpperCase() + v.slice(1),
      value: count,
    }))
    .sort((a, b) => b.value - a.value);

  const scamTypeData = Object.entries(stats.scam_type_distribution)
    .map(([t, count]) => ({ name: t.replace(/_/g, ' '), value: count }))
    .sort((a, b) => b.value - a.value);

  const timeSeriesData = stats.analyses_over_time.map((d) => ({
    date: d.date,
    Phishing: d.phishing,
    Suspicious: d.suspicious,
    Safe: d.safe,
  }));

  const brandData = [...stats.top_impersonated_brands].sort((a, b) => b.count - a.count);

  const hasVerdictData = verdictData.length > 0 && verdictData.some((d) => d.value > 0);

  return (
    <div className="space-y-6 animate-in">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-medium tracking-tight">Analytics</h1>
          <p className="text-sm text-ink-lightSecondary dark:text-ink-secondary mt-1">
            30-day scan volume, verdict breakdown, and targeted brands
          </p>
        </div>
        <span className="text-xs font-mono tabular-nums text-ink-lightMuted">
          Average latency: {stats.average_processing_time_ms > 0 ? `${stats.average_processing_time_ms.toFixed(1)}ms` : '—'}
        </span>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard title="Total scans" value={stats.total_analyses.toLocaleString()} caption="Past 30 days" />
        <StatCard title="Phishing" value={(stats.verdict_distribution.phishing || 0).toLocaleString()} caption="High-confidence detections" tone="danger" />
        <StatCard title="Suspicious" value={(stats.verdict_distribution.suspicious || 0).toLocaleString()} caption="Heuristic anomalies" tone="warning" />
        <StatCard title="Safe" value={(stats.verdict_distribution.safe || 0).toLocaleString()} caption="Verified benign" tone="safe" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Line chart for temporal trends (2/3 width, zero-based Y-axis) */}
        <div className="card min-w-0 lg:col-span-2" role="region" aria-label="Analyses over time line chart">
          <div className="card-header">
            <div className="flex items-center gap-2 min-w-0">
              <TrendingUp className="w-4 h-4 text-ink-lightMuted shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <h3 className="text-sm font-medium truncate">Daily inspection volume by verdict</h3>
            </div>
            <span className="text-xs font-mono text-ink-lightMuted shrink-0">30d</span>
          </div>
          <div className="card-body">
            {timeSeriesData.length === 0 ? (
              <ChartEmptyState heightClass="h-[300px]" message="No scan activity recorded in the last 30 days" />
            ) : (
              <ResponsiveContainer width="100%" height={300}>
                <LineChart data={timeSeriesData} margin={{ top: 10, right: 16, left: 0, bottom: 10 }}>
                  <CartesianGrid strokeDasharray="3 3" opacity={0.12} />
                  <XAxis
                    dataKey="date"
                    tickFormatter={formatDayTick}
                    tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  />
                  <YAxis domain={[0, 'auto']} allowDecimals={false} tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }} />
                  <Tooltip labelFormatter={formatDayTick} />
                  <Legend verticalAlign="top" height={28} iconType="circle" wrapperStyle={{ fontSize: '12px' }} />
                  <Line type="monotone" dataKey="Phishing" stroke="#D55E00" strokeWidth={2} dot={{ r: 3 }} />
                  <Line type="monotone" dataKey="Suspicious" stroke="#E69F00" strokeWidth={2} dot={{ r: 3 }} />
                  <Line type="monotone" dataKey="Safe" stroke="#0072B2" strokeWidth={2} dot={{ r: 3 }} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Sorted horizontal bars replace PieChart for accurate length comparison */}
        <div className="card min-w-0" role="region" aria-label="Verdict breakdown bar chart">
          <div className="card-header">
            <h3 className="text-sm font-medium truncate">Verdict breakdown</h3>
            <span className="text-xs font-mono text-ink-lightMuted shrink-0">Count</span>
          </div>
          <div className="card-body">
            {!hasVerdictData ? (
              <ChartEmptyState heightClass="h-[300px]" message="No verdict data recorded yet" />
            ) : (
              <ResponsiveContainer width="100%" height={300}>
                <BarChart data={verdictData} layout="vertical" margin={{ top: 10, right: 32, left: 8, bottom: 10 }}>
                  <CartesianGrid strokeDasharray="3 3" opacity={0.12} vertical={false} />
                  <XAxis type="number" domain={[0, 'auto']} allowDecimals={false} tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }} />
                  <YAxis type="category" dataKey="name" width={85} tick={{ fontSize: 11 }} />
                  <Tooltip formatter={(v: number) => [v.toLocaleString(), 'Scans']} />
                  <Bar dataKey="value" radius={[0, 4, 4, 0]}>
                    {verdictData.map((entry, idx) => (
                      <Cell key={idx} fill={CVD_VERDICT_COLORS[entry.name] || '#64748b'} />
                    ))}
                    <LabelList dataKey="value" position="right" style={{ fontSize: 11, fontFamily: 'JetBrains Mono', fill: '#7a8296' }} />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="card min-w-0 lg:col-span-2" role="region" aria-label="Scam vectors sorted bar chart">
          <div className="card-header">
            <div className="flex items-center gap-2 min-w-0">
              <BarChart3 className="w-4 h-4 text-ink-lightMuted shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <h3 className="text-sm font-medium truncate">Scam vectors (ranked)</h3>
            </div>
          </div>
          <div className="card-body">
            {scamTypeData.length === 0 ? (
              <ChartEmptyState heightClass="h-[260px]" message="No scam vectors detected yet" />
            ) : (
              <ResponsiveContainer width="100%" height={260}>
                <BarChart data={scamTypeData} layout="vertical" margin={{ top: 8, right: 32, left: 10, bottom: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" opacity={0.12} vertical={false} />
                  <XAxis type="number" domain={[0, 'auto']} allowDecimals={false} tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }} />
                  <YAxis type="category" dataKey="name" width={120} tick={{ fontSize: 11 }} />
                  <Tooltip formatter={(v: number) => [v.toLocaleString(), 'Detections']} />
                  <Bar dataKey="value" radius={[0, 4, 4, 0]} fill="#2563eb">
                    <LabelList dataKey="value" position="right" style={{ fontSize: 11, fontFamily: 'JetBrains Mono', fill: '#7a8296' }} />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="card min-w-0" role="region" aria-label="Targeted brands ranked bar chart">
          <div className="card-header">
            <div className="flex items-center gap-2 min-w-0">
              <Shield className="w-4 h-4 text-ink-lightMuted shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <h3 className="text-sm font-medium truncate">Targeted brands (ranked)</h3>
            </div>
          </div>
          <div className="card-body">
            {brandData.length === 0 ? (
              <ChartEmptyState heightClass="h-[260px]" message="No impersonated brands recorded yet" />
            ) : (
              <ResponsiveContainer width="100%" height={260}>
                <BarChart data={brandData} layout="vertical" margin={{ top: 8, right: 32, left: 10, bottom: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" opacity={0.12} vertical={false} />
                  <XAxis type="number" domain={[0, 'auto']} allowDecimals={false} tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }} />
                  <YAxis type="category" dataKey="brand" width={110} tick={{ fontSize: 11 }} />
                  <Tooltip formatter={(v: number) => [v.toLocaleString(), 'Mentions']} />
                  <Bar dataKey="count" radius={[0, 4, 4, 0]} fill="#64748b">
                    <LabelList dataKey="count" position="right" style={{ fontSize: 11, fontFamily: 'JetBrains Mono', fill: '#7a8296' }} />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function ChartEmptyState({ heightClass, message }: { heightClass: string; message: string }) {
  return (
    <div className={`${heightClass} flex items-center justify-center rounded-md border border-dashed bg-ink-lightRaised/30 dark:bg-ink-raised/30 px-4 text-center`}>
      <p className="text-xs text-ink-lightMuted dark:text-ink-muted">{message}</p>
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
    <div className="card p-4 sm:p-5 min-w-0 space-y-2">
      <span className="text-xs text-ink-lightSecondary dark:text-ink-secondary block">{title}</span>
      <span className={`text-2xl sm:text-3xl font-medium tabular-nums tracking-tight block truncate ${colors[tone]}`}>{value}</span>
      <span className="text-xs text-ink-lightMuted dark:text-ink-muted block">{caption}</span>
    </div>
  );
}

export default AnalyticsPage;
