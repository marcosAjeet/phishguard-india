import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { Badge, VerdictBadge, SeverityBadge } from '../components/ui/Badge';

describe('Badge Component', () => {
  it('renders default badge with children text', () => {
    render(<Badge>Test Badge</Badge>);
    expect(screen.getByText('Test Badge')).toBeInTheDocument();
  });

  it('renders verdict badges correctly', () => {
    const { rerender } = render(<VerdictBadge verdict="safe" />);
    expect(screen.getByText('Safe')).toBeInTheDocument();

    rerender(<VerdictBadge verdict="suspicious" />);
    expect(screen.getByText('Suspicious')).toBeInTheDocument();

    rerender(<VerdictBadge verdict="phishing" />);
    expect(screen.getByText('Phishing')).toBeInTheDocument();
  });

  it('renders severity badges correctly', () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText('Critical')).toBeInTheDocument();
  });
});
