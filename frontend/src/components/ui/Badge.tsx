import { clsx } from 'clsx';

interface BadgeProps {
  children: React.ReactNode;
  variant?: 'safe' | 'suspicious' | 'phishing' | 'default';
  className?: string;
}

export function Badge({ children, variant = 'default', className }: BadgeProps) {
  const variantClasses = {
    safe: 'bg-risk-safe/10 dark:bg-risk-safeDark/15 text-risk-safe dark:text-risk-safeDark border border-risk-safe/25 dark:border-risk-safeDark/25',
    suspicious: 'bg-risk-suspicious/10 dark:bg-risk-suspiciousDark/15 text-risk-suspicious dark:text-risk-suspiciousDark border border-risk-suspicious/25 dark:border-risk-suspiciousDark/25',
    phishing: 'bg-risk-phishing/10 dark:bg-risk-phishingDark/15 text-risk-phishing dark:text-risk-phishingDark border border-risk-phishing/25 dark:border-risk-phishingDark/25',
    default: 'bg-ink-lightRaised dark:bg-ink-raised text-ink-lightSecondary dark:text-ink-secondary border',
  };

  return (
    <span
      className={clsx(
        'inline-flex items-center px-2 py-0.5 rounded-xs text-xs font-medium tabular-nums',
        variantClasses[variant],
        className
      )}
    >
      {children}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: 'safe' | 'suspicious' | 'phishing' }) {
  const labels = {
    safe: 'Safe',
    suspicious: 'Suspicious',
    phishing: 'Phishing',
  };
  return <Badge variant={verdict}>{labels[verdict]}</Badge>;
}

export function SeverityBadge({ severity }: { severity: 'info' | 'low' | 'medium' | 'high' | 'critical' }) {
  const variantMap = {
    info: 'default' as const,
    low: 'default' as const,
    medium: 'suspicious' as const,
    high: 'phishing' as const,
    critical: 'phishing' as const,
  };
  const labels = {
    info: 'Info',
    low: 'Low',
    medium: 'Medium',
    high: 'High',
    critical: 'Critical',
  };
  return <Badge variant={variantMap[severity]}>{labels[severity]}</Badge>;
}
