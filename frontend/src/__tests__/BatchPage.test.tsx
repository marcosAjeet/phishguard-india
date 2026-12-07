import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { toast } from 'react-hot-toast';
import { BatchPage } from '../pages/BatchPage';
import { api } from '../services/api';

function renderBatchPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <BatchPage />
    </QueryClientProvider>
  );
}

describe('BatchPage', () => {
  afterEach(() => {
    vi.clearAllMocks();
  });

  it('rejects non-CSV and >10 MB files client-side', () => {
    const toastErrSpy = vi.spyOn(toast, 'error');
    renderBatchPage();

    const fileInput = screen.getByLabelText('CSV file input') as HTMLInputElement;
    const txtFile = new File(['url\nhttps://example.com\n'], 'urls.txt', { type: 'text/plain' });
    fireEvent.change(fileInput, { target: { files: [txtFile] } });
    expect(toastErrSpy).toHaveBeenCalledWith('Upload a CSV file (.csv)');

    const bigCsv = new File(['url\n'], 'huge.csv', { type: 'text/csv' });
    Object.defineProperty(bigCsv, 'size', { value: 10 * 1024 * 1024 + 1 });
    fireEvent.change(fileInput, { target: { files: [bigCsv] } });
    expect(toastErrSpy).toHaveBeenCalledWith('CSV file exceeds 10 MB limit');
  });

  it('parses RFC-4180 CSV and renders original 1-based row index (item.index + 1) when filtered', async () => {
    const batchSpy = vi.spyOn(api, 'analyzeBatch').mockResolvedValue({
      total: 2,
      successful: 2,
      failed: 0,
      results: [
        {
          index: 0,
          input: 'https://safe.example.org',
          analysis_type: 'url',
          result: { verdict: 'safe', risk_score: 5, confidence: 0.99, processing_time_ms: 4 },
        },
        {
          index: 1,
          input: 'Dear Customer, KYC blocked',
          analysis_type: 'message',
          result: { verdict: 'phishing', risk_score: 92, confidence: 0.96, scam_subtype: 'kyc_bank_block', processing_time_ms: 8 },
        },
      ],
    });

    renderBatchPage();
    const csvContent = 'url,message\nhttps://safe.example.org,\n,"Dear Customer, KYC blocked"\n';
    const csvFile = new File([csvContent], 'batch.csv', { type: 'text/csv' });

    const fileInput = screen.getByLabelText('CSV file input') as HTMLInputElement;
    fireEvent.change(fileInput, { target: { files: [csvFile] } });

    fireEvent.click(await screen.findByRole('button', { name: /Analyze batch/i }));

    await waitFor(() =>
      expect(batchSpy).toHaveBeenCalledWith([
        { url: 'https://safe.example.org' },
        { message: 'Dear Customer, KYC blocked' },
      ])
    );

    expect(await screen.findByText('Results (2 items)')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /^phishing$/i }));
    const phishingRow = screen.getByText('Dear Customer, KYC blocked').closest('tr');
    expect(phishingRow).not.toBeNull();
    const rowCells = within(phishingRow as HTMLElement).getAllByRole('cell');
    expect(rowCells[0]).toHaveTextContent('2');
    expect(screen.queryByText('https://safe.example.org')).not.toBeInTheDocument();
  });
});
