import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Toaster, toast } from 'react-hot-toast';
import { AnalyzePage } from '../pages/AnalyzePage';
import { api } from '../services/api';

function renderAnalyzePage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <Toaster />
      <AnalyzePage />
    </QueryClientProvider>
  );
}

const mockMessageResult = {
  request_id: 'req-msg-1',
  result: {
    verdict: 'phishing' as const,
    risk_score: 88,
    confidence: 0.94,
    analysis_type: 'message' as const,
    input_hash: 'abc123',
    fired_rules: [
      {
        rule_id: 'kyc_rule',
        name: 'KYC urgency',
        severity: 'high' as const,
        weight: 30,
        description: 'Urgent KYC block lure',
        matched_value: 'KYC',
      },
    ],
    top_features: [],
    extracted_entities: {
      urls: [],
      phone_numbers: [],
      email_addresses: [],
      money_amounts: [],
      brands: ['SBI'],
      otps: [],
    },
    scam_subtype: 'kyc_bank_block',
    advice: [{ action: 'Do not click', description: 'Ignore link', priority: 1 }],
    processing_time_ms: 12.4,
    model_version: '1.1.0',
  },
};

describe('AnalyzePage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('surfaces FastAPI detail error message on 422 / 413 rejection', async () => {
    const toastErrSpy = vi.spyOn(toast, 'error');
    vi.spyOn(api, 'analyzeUrl').mockRejectedValue({
      isAxiosError: true,
      message: 'Request failed with status code 422',
      response: { status: 422, data: { detail: 'URL exceeds 2048 chars' } },
    });

    renderAnalyzePage();
    const textarea = screen.getByLabelText(/URL, message, or QR context input/i);
    fireEvent.change(textarea, { target: { value: 'https://evil.example/test' } });
    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }));

    await waitFor(() => {
      expect(toastErrSpy).toHaveBeenCalledWith('URL exceeds 2048 chars');
    });
    expect(screen.queryByText(/Running threat inspection pipeline/i)).not.toBeInTheDocument();
  });

  it('blocks >5 MB image files client-side and auto-switches valid images to image mode', async () => {
    const toastErrSpy = vi.spyOn(toast, 'error');
    const analyzeImgSpy = vi.spyOn(api, 'analyzeImage');

    const { container } = renderAnalyzePage();
    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;

    const oversized = new File(['x'], 'huge.png', { type: 'image/png' });
    Object.defineProperty(oversized, 'size', { value: 5 * 1024 * 1024 + 1 });
    fireEvent.change(fileInput, { target: { files: [oversized] } });

    expect(toastErrSpy).toHaveBeenCalledWith('Image exceeds 5 MB limit');
    expect(analyzeImgSpy).not.toHaveBeenCalled();

    const validFile = new File(['png-bytes'], 'qr.png', { type: 'image/png' });
    fireEvent.change(fileInput, { target: { files: [validFile] } });

    expect(await screen.findByText('QR image scan')).toBeInTheDocument();
  });

  it('routes schemeless URLs vs mixed text+URL accurately in Auto mode', async () => {
    const urlSpy = vi.spyOn(api, 'analyzeUrl').mockResolvedValue({
      request_id: 'req-u1',
      result: { ...mockMessageResult.result, analysis_type: 'url', fired_rules: [] },
    });
    const msgSpy = vi.spyOn(api, 'analyzeMessage').mockResolvedValue(mockMessageResult);

    renderAnalyzePage();
    const textarea = screen.getByLabelText(/URL, message, or QR context input/i);

    fireEvent.change(textarea, { target: { value: 'sbi-kyc-update.top/login' } });
    expect(screen.getByText('URL inspection')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }));
    await waitFor(() => expect(urlSpy).toHaveBeenCalledWith('sbi-kyc-update.top/login', true, true));

    fireEvent.change(textarea, { target: { value: 'https://evil.com your KYC blocked' } });
    expect(screen.getByText('Message NLP')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }));
    await waitFor(() =>
      expect(msgSpy).toHaveBeenCalledWith('https://evil.com your KYC blocked', true)
    );
  });

  it('freezes submittedText snapshot for MessageHighlighter and resets feedback/request state on Clear', async () => {
    vi.spyOn(api, 'analyzeMessage').mockResolvedValue(mockMessageResult);

    renderAnalyzePage();
    const textarea = screen.getByLabelText(/URL, message, or QR context input/i);

    fireEvent.change(textarea, { target: { value: 'Update your KYC now' } });
    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }));

    expect(await screen.findByText('Matched phrases in message')).toBeInTheDocument();
    expect(screen.getByText('Flag false positive')).toBeInTheDocument();

    // Mutate omnibar text after scan; highlighted snapshot should remain frozen
    fireEvent.change(textarea, { target: { value: 'Completely different draft' } });
    const kycElements = screen.getAllByText('KYC');
    expect(kycElements.some((el) => el.tagName === 'MARK')).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: /^Clear$/i }));
    expect(screen.queryByText('Matched phrases in message')).not.toBeInTheDocument();
    expect(screen.queryByText('Flag false positive')).not.toBeInTheDocument();
  });

  it('keeps attached-image banner and Remove button visible when FileReader.onerror fires', async () => {
    const toastErrSpy = vi.spyOn(toast, 'error');
    const OriginalFileReader = window.FileReader;
    class FailingFileReader {
      onload: ((this: FileReader, ev: ProgressEvent<FileReader>) => unknown) | null = null;
      onerror: ((this: FileReader, ev: ProgressEvent<FileReader>) => unknown) | null = null;
      readAsDataURL() {
        setTimeout(() => {
          this.onerror?.call(this as unknown as FileReader, new ProgressEvent('error') as ProgressEvent<FileReader>);
        }, 0);
      }
    }
    vi.stubGlobal('FileReader', FailingFileReader);

    try {
      const { container } = renderAnalyzePage();
      const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
      const validFile = new File(['png-bytes'], 'broken-preview.png', { type: 'image/png' });
      fireEvent.change(fileInput, { target: { files: [validFile] } });

      expect(await screen.findByText('broken-preview.png')).toBeInTheDocument();
      const removeBtn = screen.getByRole('button', { name: /Remove attached image/i });
      expect(removeBtn).toBeInTheDocument();
      expect(screen.getByText('QR image scan')).toBeInTheDocument();
      await waitFor(() => expect(toastErrSpy).toHaveBeenCalledWith('Failed to preview image'));

      fireEvent.click(removeBtn);
      expect(screen.queryByText('broken-preview.png')).not.toBeInTheDocument();
      expect(screen.getByText('URL inspection')).toBeInTheDocument();
    } finally {
      vi.stubGlobal('FileReader', OriginalFileReader);
    }
  });

  it('accepts valid raster drops with empty MIME type while rejecting SVG without MIME', async () => {
    const toastErrSpy = vi.spyOn(toast, 'error');
    const { container } = renderAnalyzePage();
    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;

    const svgNoMime = new File(['<svg/>'], 'evil.svg', { type: '' });
    fireEvent.change(fileInput, { target: { files: [svgNoMime] } });
    expect(toastErrSpy).toHaveBeenCalledWith('Upload a raster image (PNG, JPG, WEBP, GIF, BMP)');
    expect(screen.queryByText('evil.svg')).not.toBeInTheDocument();

    const pngNoMime = new File(['png-bytes'], 'dropped-qr.png', { type: '' });
    fireEvent.change(fileInput, { target: { files: [pngNoMime] } });
    expect(await screen.findByText('dropped-qr.png')).toBeInTheDocument();
    expect(screen.getByText('QR image scan')).toBeInTheDocument();
  });

  it('renders formatted labels for digital_arrest & policy_scam and all extracted entity types with empty fallback', async () => {
    const analyzeMsgSpy = vi.spyOn(api, 'analyzeMessage').mockResolvedValueOnce({
      request_id: 'req-da-1',
      result: {
        ...mockMessageResult.result,
        scam_subtype: 'digital_arrest',
        extracted_entities: {
          urls: [],
          phone_numbers: [],
          email_addresses: ['officer@fake-cbi.in'],
          money_amounts: ['Rs. 50000'],
          brands: [],
          otps: ['842910'],
        },
      },
    }).mockResolvedValueOnce({
      request_id: 'req-ps-1',
      result: {
        ...mockMessageResult.result,
        verdict: 'safe',
        risk_score: 10,
        scam_subtype: 'policy_scam',
        extracted_entities: {
          urls: [],
          phone_numbers: [],
          email_addresses: [],
          money_amounts: [],
          brands: [],
          otps: [],
        },
      },
    });

    renderAnalyzePage();
    const textarea = screen.getByLabelText(/URL, message, or QR context input/i);

    fireEvent.change(textarea, { target: { value: 'Digital arrest warrant Rs. 50000' } });
    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }));

    expect(await screen.findByText('Digital Arrest / Cyber Police Extortion')).toBeInTheDocument();
    expect(screen.getByText('officer@fake-cbi.in')).toBeInTheDocument();
    expect(screen.getByText('Rs. 50000')).toBeInTheDocument();
    expect(screen.getByText('842910')).toBeInTheDocument();

    fireEvent.change(textarea, { target: { value: 'Policy status check message' } });
    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }));

    await waitFor(() => expect(analyzeMsgSpy).toHaveBeenCalledTimes(2));
    expect(await screen.findByText('Insurance / LIC Policy Lapse Scam')).toBeInTheDocument();
    expect(screen.getByText('No entities extracted')).toBeInTheDocument();
  });

  it('locks feedback buttons on 409 duplicate error and wraps non-UPI QR payload with title', async () => {
    const toastErrSpy = vi.spyOn(toast, 'error');
    const longPayload = 'http://sbi-kyc-update.top/login?session=' + 'a'.repeat(80);
    vi.spyOn(api, 'analyzeImage').mockResolvedValue({
      request_id: 'req-img-409',
      qr_detected: true,
      ocr_detected: false,
      decoded_payload: longPayload,
      ocr_text: null,
      upi_details: null,
      result: {
        ...mockMessageResult.result,
        analysis_type: 'image',
        scam_subtype: undefined,
      },
    });
    vi.spyOn(api, 'submitFeedback').mockRejectedValue({
      isAxiosError: true,
      message: 'Request failed with status code 409',
      response: { status: 409, data: { detail: 'Feedback already submitted for this request_id' } },
    });

    const { container } = renderAnalyzePage();
    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    const validFile = new File(['png-bytes'], 'qr-url.png', { type: 'image/png' });
    fireEvent.change(fileInput, { target: { files: [validFile] } });
    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }));

    const payloadBox = await screen.findByTitle(longPayload);
    expect(payloadBox).toHaveClass('break-all');

    const accurateBtn = screen.getByRole('button', { name: /Accurate/i });
    const flagBtn = screen.getByRole('button', { name: /Flag false positive/i });
    fireEvent.click(accurateBtn);

    await waitFor(() => {
      expect(toastErrSpy).toHaveBeenCalledWith('Feedback already submitted for this request_id');
    });
    expect(screen.getByText('Analyst feedback recorded: already recorded')).toBeInTheDocument();
    expect(accurateBtn).toBeDisabled();
    expect(flagBtn).toBeDisabled();
  });
});
