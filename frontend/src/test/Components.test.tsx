import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RiskGauge, getGaugeBand } from '../components/ui/RiskGauge';
import { MessageHighlighter, SuspiciousPhraseLegend } from '../components/ui/MessageHighlighter';
import { Layout } from '../components/layout/Layout';
import { ModelDatasetPage } from '../pages/ModelDatasetPage';
import { api } from '../services/api';

describe('RiskGauge rubric alignment & accessibility', () => {
  it('maps scores to backend thresholds (0-30 Safe, 31-60 Suspicious, 61-100 Phishing)', () => {
    expect(getGaugeBand(0).label).toBe('Safe');
    expect(getGaugeBand(30).label).toBe('Safe');
    expect(getGaugeBand(31).label).toBe('Suspicious');
    expect(getGaugeBand(60).label).toBe('Suspicious');
    expect(getGaugeBand(65).label).toBe('Phishing');
    expect(getGaugeBand(95).label).toBe('Phishing');
  });

  it('renders canvas with img role and descriptive aria-label', () => {
    render(<RiskGauge score={65} />);
    const gauge = screen.getByRole('img', { name: /Risk gauge showing 65 out of 100 \(Phishing\)/i });
    expect(gauge).toBeInTheDocument();
  });
});

describe('MessageHighlighter', () => {
  it('highlights suspicious trigger tokens case-insensitively inside <mark>', () => {
    render(
      <MessageHighlighter
        text="Dear Customer, update your KYC immediately to avoid SBI block."
        suspiciousPhrases={[
          { text: 'kyc', reason: 'Urgent KYC lure', severity: 'high', startIndex: 0, endIndex: 3 },
        ]}
      />
    );
    const mark = screen.getByText('KYC');
    expect(mark.tagName).toBe('MARK');
  });

  it('renders legend chips for suspicious phrases', () => {
    render(
      <SuspiciousPhraseLegend
        phrases={[{ text: 'OTP', reason: 'OTP request', severity: 'critical', startIndex: 0, endIndex: 3 }]}
      />
    );
    expect(screen.getByText('OTP')).toBeInTheDocument();
  });
});

describe('Layout accessibility & interactions', () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.classList.remove('dark');
  });

  it('provides skip link, theme toggle persistence, and Escape-dismissible helpline modal', () => {
    render(
      <MemoryRouter initialEntries={['/analyze']}>
        <Layout>
          <div>Workspace Content</div>
        </Layout>
      </MemoryRouter>
    );

    expect(screen.getByRole('link', { name: /Skip to main content/i })).toHaveAttribute('href', '#main-content');

    const themeBtn = screen.getByRole('button', { name: /Switch to dark theme/i });
    fireEvent.click(themeBtn);
    expect(window.localStorage.getItem('theme')).toBe('dark');
    expect(document.documentElement.classList.contains('dark')).toBe(true);

    const helplineBtn = screen.getByRole('button', { name: /Helpline 1930/i });
    fireEvent.click(helplineBtn);
    expect(screen.getByRole('dialog', { name: /Emergency response/i })).toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: /Emergency response/i })).not.toBeInTheDocument();
  });
});

describe('ModelDatasetPage live evaluation display', () => {
  it('renders observed PR-AUC and promotion gate status from evaluation API', async () => {
    vi.spyOn(api, 'getEvaluation').mockResolvedValue({
      evaluated_at: '2026-12-03T19:33:09Z',
      cv_folds: 5,
      url_model: { samples: 120, accuracy: 1, precision: 1, recall: 1, f1: 1, pr_auc: 1, roc_auc: 1, brier_score: 0.0058, false_positive_rate: 0 },
      message_model: { samples: 120, accuracy: 0.9333, precision: 0.9062, recall: 0.9667, f1: 0.9355, pr_auc: 0.9755, roc_auc: 0.9744, brier_score: 0.1296, false_positive_rate: 0.1 },
      subtype_breakdown: [{ scam_subtype: 'kyc_bank_block', support: 12, recall: 1.0 }],
      promotion_gate: { min_pr_auc: 0.85, max_fpr: 0.1, passed: true },
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <ModelDatasetPage />
      </QueryClientProvider>
    );

    expect(await screen.findByText(/Promotion gate: PASSED/i)).toBeInTheDocument();
    expect(screen.getByText(/100\.0% PR-AUC/i)).toBeInTheDocument();
    expect(screen.getByText(/97\.5% PR-AUC|97\.6% PR-AUC/i)).toBeInTheDocument();
  });
});
