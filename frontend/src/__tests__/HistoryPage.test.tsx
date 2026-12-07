import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { HistoryPage } from '../pages/HistoryPage';
import { api } from '../services/api';

function renderHistoryPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <HistoryPage />
    </QueryClientProvider>
  );
}

describe('HistoryPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('retains search input focus across 300ms debounce and loading transitions', async () => {
    const getHistorySpy = vi.spyOn(api, 'getHistory').mockResolvedValue({
      items: [
        {
          id: 1,
          request_id: 'req-1',
          analysis_type: 'url',
          input_preview: 'https://onlinesbi.sbi.bank.in',
          verdict: 'safe',
          risk_score: 5,
          scam_subtype: null,
          created_at: '2026-12-03T10:00:00Z',
        },
      ],
      total: 1,
      page: 1,
      page_size: 20,
    });

    renderHistoryPage();
    const searchInput = await screen.findByLabelText('Search history');
    searchInput.focus();
    expect(document.activeElement).toBe(searchInput);

    fireEvent.change(searchInput, { target: { value: 's' } });
    fireEvent.change(searchInput, { target: { value: 'sb' } });
    fireEvent.change(searchInput, { target: { value: 'sbi' } });

    expect(document.activeElement).toBe(searchInput);

    await waitFor(
      () => {
        expect(getHistorySpy).toHaveBeenCalledWith(
          1,
          20,
          expect.objectContaining({ search: 'sbi' })
        );
      },
      { timeout: 1500 }
    );

    expect(document.activeElement).toBe(searchInput);
  });

  it('renders error alert with Retry button instead of infinite spinner and refetches on click', async () => {
    const getHistorySpy = vi
      .spyOn(api, 'getHistory')
      .mockRejectedValueOnce(new Error('Database unavailable'))
      .mockResolvedValueOnce({
        items: [
          {
            id: 2,
            request_id: 'req-2',
            analysis_type: 'image',
            input_preview: 'upi://pay?pa=scam@ybl',
            verdict: 'phishing',
            risk_score: 88,
            scam_subtype: 'upi_refund_collect',
            created_at: '2026-12-03T11:00:00Z',
          },
        ],
        total: 1,
        page: 1,
        page_size: 20,
      });

    renderHistoryPage();

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/Failed to load history/i);
    expect(alert).toHaveTextContent(/Database unavailable/i);
    expect(screen.queryByLabelText('Loading')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));

    expect(await screen.findByText('upi://pay?pa=scam@ybl')).toBeInTheDocument();
    expect(getHistorySpy).toHaveBeenCalledTimes(2);
  });

  it('includes QR / Image filter option and requires confirmation before clearing history', async () => {
    vi.spyOn(api, 'getHistory').mockResolvedValue({
      items: [
        {
          id: 3,
          request_id: 'req-3',
          analysis_type: 'message',
          input_preview: 'Your KYC is blocked',
          verdict: 'phishing',
          risk_score: 90,
          scam_subtype: 'kyc_bank_block',
          created_at: '2026-12-03T12:00:00Z',
        },
      ],
      total: 1,
      page: 1,
      page_size: 20,
    });
    const clearSpy = vi.spyOn(api, 'clearHistory').mockResolvedValue({ status: 'cleared' });

    renderHistoryPage();
    await screen.findByText('Your KYC is blocked');

    const surfaceSelect = screen.getByLabelText('Filter by surface');
    expect(screen.getByRole('option', { name: 'QR / Image' })).toHaveValue('image');
    fireEvent.change(surfaceSelect, { target: { value: 'image' } });
    expect((surfaceSelect as HTMLSelectElement).value).toBe('image');

    fireEvent.click(screen.getByRole('button', { name: /Clear history/i }));
    expect(clearSpy).not.toHaveBeenCalled();
    expect(screen.getByRole('alertdialog', { name: /Confirm clear history/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Cancel/i }));
    expect(clearSpy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: /Clear history/i }));
    fireEvent.click(screen.getByRole('button', { name: /Confirm clear/i }));
    await waitFor(() => expect(clearSpy).toHaveBeenCalledTimes(1));
  });

  it('neutralizes CSV formula payloads and calls URL.revokeObjectURL on export', async () => {
    vi.spyOn(api, 'getHistory').mockResolvedValue({
      items: [
        {
          id: 4,
          request_id: 'req-4',
          analysis_type: 'message',
          input_preview: '=CMD()',
          verdict: 'suspicious',
          risk_score: 55,
          scam_subtype: 'otp_theft',
          created_at: '2026-12-03T13:00:00Z',
        },
      ],
      total: 1,
      page: 1,
      page_size: 20,
    });

    const blobPayloads: BlobPart[][] = [];
    const OriginalBlob = globalThis.Blob;
    class MockBlob extends OriginalBlob {
      constructor(parts?: BlobPart[], options?: BlobPropertyBag) {
        super(parts, options);
        if (parts) blobPayloads.push(parts);
      }
    }
    vi.stubGlobal('Blob', MockBlob);

    const createSpy = vi.fn(() => 'blob:history-csv');
    const revokeSpy = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { value: createSpy, writable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeSpy, writable: true });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    renderHistoryPage();
    await screen.findByText('=CMD()');

    fireEvent.click(screen.getByRole('button', { name: /Export CSV/i }));

    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(revokeSpy).toHaveBeenCalledWith('blob:history-csv');
    const exportedText = blobPayloads[0].join('');
    expect(exportedText).toContain("'=CMD()");
    expect(exportedText).toContain('otp_theft');

    vi.unstubAllGlobals();
  });
});
