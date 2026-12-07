import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AnalyticsPage, formatDayTick } from '../pages/AnalyticsPage';
import { ModelDatasetPage } from '../pages/ModelDatasetPage';
import { Layout } from '../components/layout/Layout';
import { api } from '../services/api';

function renderWithQuery(ui: React.ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

describe('AnalyticsPage', () => {
  afterEach(() => {
    vi.clearAllMocks();
  });

  it('renders error alert with Retry button on API failure and refetches', async () => {
    const getStatsSpy = vi
      .spyOn(api, 'getStats')
      .mockRejectedValueOnce(new Error('Stats service down'))
      .mockResolvedValueOnce({
        total_analyses: 0,
        verdict_distribution: {},
        scam_type_distribution: {},
        analyses_over_time: [],
        top_impersonated_brands: [],
        average_processing_time_ms: 0,
      });

    renderWithQuery(<AnalyticsPage />);

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/Failed to load analytics/i);
    expect(alert).toHaveTextContent(/Stats service down/i);

    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));

    expect(
      await screen.findByText('No scan activity recorded in the last 30 days')
    ).toBeInTheDocument();
    expect(screen.getByText('No verdict data recorded yet')).toBeInTheDocument();
    expect(screen.getByText('No scam vectors detected yet')).toBeInTheDocument();
    expect(screen.getByText('No impersonated brands recorded yet')).toBeInTheDocument();
    expect(screen.getByText(/Average latency: —/)).toBeInTheDocument();
    expect(getStatsSpy).toHaveBeenCalledTimes(2);
  });

  it('formats YYYY-MM-DD strings with parseISO without UTC day shift', () => {
    expect(formatDayTick('2026-12-03')).toBe('Dec 3');
    expect(formatDayTick('2026-01-01')).toBe('Jan 1');
    expect(formatDayTick('not-a-date')).toBe('not-a-date');
  });
});

describe('ModelDatasetPage error & empty states', () => {
  afterEach(() => {
    vi.clearAllMocks();
  });

  it('renders inline error alert with Retry button and empty subtype fallback row', async () => {
    const getEvalSpy = vi
      .spyOn(api, 'getEvaluation')
      .mockRejectedValueOnce(new Error('Evaluation timeout'))
      .mockResolvedValueOnce({
        evaluated_at: '2026-12-03T19:33:09Z',
        cv_folds: 5,
        url_model: { samples: 120, accuracy: 1, precision: 1, recall: 1, f1: 1, pr_auc: 1, roc_auc: 1, brier_score: 0.005, false_positive_rate: 0 },
        message_model: { samples: 120, accuracy: 0.94, precision: 0.91, recall: 0.96, f1: 0.93, pr_auc: 0.975, roc_auc: 0.974, brier_score: 0.12, false_positive_rate: 0.08 },
        subtype_breakdown: [],
        promotion_gate: { min_pr_auc: 0.85, max_fpr: 0.1, passed: true },
      });

    renderWithQuery(<ModelDatasetPage />);

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/Failed to load model evaluation metrics/i);
    expect(alert).toHaveTextContent(/Evaluation timeout/i);

    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));

    expect(await screen.findByText(/Promotion gate: PASSED/i)).toBeInTheDocument();
    expect(screen.getByText('No scam-subtype holdout metrics available')).toBeInTheDocument();
    expect(getEvalSpy).toHaveBeenCalledTimes(2);
  });
});

describe('Layout mobile drawer & focus restoration', () => {
  it('opens Emergency response modal from mobile drawer and restores focus on close', () => {
    render(
      <MemoryRouter initialEntries={['/analyze']}>
        <Layout>
          <div>Content</div>
        </Layout>
      </MemoryRouter>
    );

    const menuBtn = screen.getByRole('button', { name: /Open navigation menu/i });
    menuBtn.focus();
    fireEvent.click(menuBtn);

    const drawer = screen.getByRole('dialog', { name: /PhishGuard/i });
    expect(drawer).toBeInTheDocument();

    const emergencyDrawerBtn = screen.getByRole('button', { name: /Emergency response \(1930\)/i });
    fireEvent.click(emergencyDrawerBtn);

    const modal = screen.getByRole('dialog', { name: /Emergency response/i });
    expect(modal).toBeInTheDocument();
    expect(modal.contains(document.activeElement)).toBe(true);

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: /Emergency response/i })).not.toBeInTheDocument();
    expect(document.activeElement).toBe(menuBtn);
  });
});
