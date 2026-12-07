import { useState, useCallback, useRef, useEffect } from 'react';
import axios from 'axios';
import { useMutation } from '@tanstack/react-query';
import {
  Shield, Copy, AlertTriangle, QrCode, Upload, CheckCircle2, ExternalLink,
  PhoneCall, Flame, FileCheck2, Globe, MessageSquare, Cpu, RotateCcw,
  Check, ArrowRight, Database, Hash, X, FileSearch,
} from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api, getApiErrorMessage } from '../services/api';
import { classifyOmnibarInput } from '../utils/inputClassifier';
import { RiskGauge } from '../components/ui/RiskGauge';
import { SeverityBadge } from '../components/ui/Badge';
import { FeatureContributionChart } from '../components/charts/FeatureContributionChart';
import { MessageHighlighter, SuspiciousPhraseLegend } from '../components/ui/MessageHighlighter';
import { LoadingOverlay } from '../components/ui/LoadingSpinner';

interface AnalysisResult {
  verdict: 'safe' | 'suspicious' | 'phishing';
  risk_score: number;
  confidence: number;
  analysis_type: 'url' | 'message' | 'image';
  input_hash: string;
  fired_rules: Array<{
    rule_id: string;
    name: string;
    severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
    weight: number;
    description: string;
    matched_value?: string;
  }>;
  top_features: Array<{
    feature: string;
    value: unknown;
    contribution: number;
    description: string;
  }>;
  extracted_entities: {
    urls: string[];
    phone_numbers: string[];
    email_addresses: string[];
    money_amounts: string[];
    brands: string[];
    otps: string[];
  };
  scam_subtype?: string;
  advice: Array<{ action: string; description: string; priority: number }>;
  processing_time_ms: number;
  model_version: string;
  threat_intel_match?: { match_type: string; feed: string; confidence: number; indicator: string } | null;
  quishing_detected?: boolean;
  favicon_brand_mismatch?: boolean;
  official_brand_verified?: boolean;
  verified_brand_name?: string;
  xai_attribution?: Array<{
    name: string;
    category: 'threat' | 'trust';
    impact: number;
    description: string;
    evidence?: string;
  }>;
}

const VERDICT_LABELS = { safe: 'Safe', suspicious: 'Suspicious', phishing: 'Phishing' };

const SCAM_SUBTYPE_LABELS: Record<string, string> = {
  kyc_bank_block: 'KYC / Bank Account Block',
  upi_refund_collect: 'UPI Refund / Collect Request',
  fake_courier_post: 'Fake Courier / Postal Delivery',
  electricity_bill: 'Electricity Bill Disconnection',
  job_wfh: 'Job / Part-time WFH Scam',
  lottery_kbc: 'Lottery / KBC / Prize Winner',
  loan_app_threats: 'Predatory Loan App Harassment',
  investment_crypto: 'High-Return Crypto / Stock Trading',
  otp_theft: 'Credential & OTP Harvesting',
  fake_support: 'Fake Customer Care Helpline',
  parcel_echallan: 'Parcel / E-Challan / Tax Notice',
  digital_arrest: 'Digital Arrest / Cyber Police Extortion',
  policy_scam: 'Insurance / LIC Policy Lapse Scam',
};

const PRESETS = [
  { label: 'PayPay phish', type: 'url' as const, value: 'http://paypay.security-check.xyz/login', tag: 'Feed hit', variant: 'danger' as const },
  { label: 'India Post scam', type: 'url' as const, value: 'https://indiapost-parcel-tracking-update.in/verify', tag: 'Lookalike', variant: 'danger' as const },
  { label: 'SBI official portal', type: 'url' as const, value: 'https://onlinesbi.sbi.bank.in/', tag: 'Verified', variant: 'safe' as const },
  {
    label: 'SBI KYC block SMS',
    type: 'message' as const,
    value: 'Dear Customer, Your SBI YONO Account will be blocked today. Please update your PAN Card immediately by clicking: http://sbi-kyc-update.top/login to avoid suspension.',
    tag: 'KYC lure',
    variant: 'danger' as const,
  },
  {
    label: 'Electricity disconnect SMS',
    type: 'message' as const,
    value: 'Dear consumer, your electricity power will be disconnected tonight at 9:30 PM from the main grid because your previous month bill was not updated. Please immediately contact our power officer at 9876543210.',
    tag: 'Fear appeal',
    variant: 'danger' as const,
  },
  {
    label: 'UPI cashback SMS',
    type: 'message' as const,
    value: 'Congratulations! You received cash reward of Rs. 4,999 from PhonePe Cashback. Enter UPI PIN to approve your refund immediately.',
    tag: 'UPI collect',
    variant: 'danger' as const,
  },
  { label: 'Google sign-in', type: 'url' as const, value: 'https://accounts.google.com/signin', tag: 'Benign', variant: 'safe' as const },
];

type OmnibarMode = 'auto' | 'url' | 'message' | 'image';

export function AnalyzePage() {
  const [omnibarText, setOmnibarText] = useState('');
  const [selectedMode, setSelectedMode] = useState<OmnibarMode>('auto');
  const [detectedType, setDetectedType] = useState<'url' | 'message' | 'image'>('url');
  const [selectedImage, setSelectedImage] = useState<File | null>(null);
  const [imagePreview, setImagePreview] = useState<string | null>(null);
  const [extractUrls, setExtractUrls] = useState(true);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [requestId, setRequestId] = useState<string | null>(null);
  const [imageMeta, setImageMeta] = useState<{
    qrDetected?: boolean;
    ocrDetected?: boolean;
    ocrText?: string | null;
    decodedPayload?: string | null;
    upiDetails?: { payee_vpa?: string; payee_name?: string; amount?: string; note?: string } | null;
  } | null>(null);
  const [feedbackSent, setFeedbackSent] = useState<string | null>(null);
  const [submittedText, setSubmittedText] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [isDragOver, setIsDragOver] = useState(false);
  const [isFocused, setIsFocused] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const omnibarRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    if (selectedImage) {
      setDetectedType('image');
      return;
    }
    setDetectedType(classifyOmnibarInput(omnibarText));
  }, [omnibarText, selectedImage]);

  const effectiveType = selectedMode === 'auto' ? detectedType : selectedMode;

  const analyzeUrlMutation = useMutation({
    mutationFn: (url: string) => api.analyzeUrl(url, true, true),
    onSuccess: (data) => {
      setResult(data.result);
      setRequestId(data.request_id || null);
      setImageMeta(null);
      setFeedbackSent(null);
      setSubmittedText('');
      toast.success(`Analysis complete: ${VERDICT_LABELS[data.result.verdict as keyof typeof VERDICT_LABELS] || data.result.verdict}`);
    },
    onError: (error: unknown) => toast.error(getApiErrorMessage(error, 'Failed to analyze URL')),
    onSettled: () => setIsLoading(false),
  });

  const analyzeMessageMutation = useMutation({
    mutationFn: ({ text, extractUrls }: { text: string; extractUrls: boolean }) => api.analyzeMessage(text, extractUrls),
    onSuccess: (data, variables) => {
      setResult(data.result);
      setRequestId(data.request_id || null);
      setImageMeta(null);
      setFeedbackSent(null);
      setSubmittedText(variables.text);
      toast.success(`Analysis complete: ${VERDICT_LABELS[data.result.verdict as keyof typeof VERDICT_LABELS] || data.result.verdict}`);
    },
    onError: (error: unknown) => toast.error(getApiErrorMessage(error, 'Failed to analyze message')),
    onSettled: () => setIsLoading(false),
  });

  const analyzeImageMutation = useMutation({
    mutationFn: (file: File) => api.analyzeImage(file),
    onSuccess: (data) => {
      setResult(data.result);
      setRequestId(data.request_id || null);
      setImageMeta({
        qrDetected: data.qr_detected,
        ocrDetected: data.ocr_detected,
        ocrText: data.ocr_text,
        decodedPayload: data.decoded_payload,
        upiDetails: data.upi_details,
      });
      setFeedbackSent(null);
      setSubmittedText('');
      const v = VERDICT_LABELS[data.result.verdict as keyof typeof VERDICT_LABELS] || data.result.verdict;
      if (data.qr_detected) toast.success(`QR code decoded: ${v}`);
      else if (data.ocr_detected) toast.success(`Screenshot OCR scanned: ${v}`);
      else toast.success(`Image analysis complete: ${v}`);
    },
    onError: (error: unknown) => toast.error(getApiErrorMessage(error, 'Failed to analyze image')),
    onSettled: () => setIsLoading(false),
  });

  const feedbackMutation = useMutation({
    mutationFn: ({ reqId, label }: { reqId: string; label: 'safe' | 'suspicious' | 'phishing' }) =>
      api.submitFeedback(reqId, label),
    onSuccess: (data, variables) => {
      const recordedLabel = data?.true_label || variables.label;
      setFeedbackSent(recordedLabel);
      toast.success(`Feedback logged (${recordedLabel}) for active-learning pipeline`);
    },
    onError: (error: unknown) => {
      if (axios.isAxiosError(error) && error.response?.status === 409) {
        setFeedbackSent('already recorded');
      }
      toast.error(getApiErrorMessage(error, 'Failed to submit feedback'));
    },
  });

  const handleExecute = useCallback(() => {
    if (effectiveType === 'image') {
      if (!selectedImage) { toast.error('Attach or drop an image first'); return; }
      setIsLoading(true);
      analyzeImageMutation.mutate(selectedImage);
    } else if (effectiveType === 'message') {
      if (!omnibarText.trim()) { toast.error('Enter message text to inspect'); return; }
      setIsLoading(true);
      analyzeMessageMutation.mutate({ text: omnibarText.trim(), extractUrls });
    } else {
      if (!omnibarText.trim()) { toast.error('Enter a URL or hostname'); return; }
      setIsLoading(true);
      analyzeUrlMutation.mutate(omnibarText.trim());
    }
  }, [effectiveType, selectedImage, omnibarText, extractUrls, analyzeImageMutation, analyzeMessageMutation, analyzeUrlMutation]);

  const handleImageSelect = (file: File) => {
    const isValidImageMime = file.type
      ? file.type.startsWith('image/') && file.type !== 'image/svg+xml'
      : /\.(png|jpe?g|webp|gif|bmp)$/i.test(file.name);
    if (!isValidImageMime || file.name.toLowerCase().endsWith('.svg')) {
      if (fileInputRef.current) fileInputRef.current.value = '';
      toast.error('Upload a raster image (PNG, JPG, WEBP, GIF, BMP)');
      return;
    }
    if (file.size === 0) {
      if (fileInputRef.current) fileInputRef.current.value = '';
      toast.error('Image file is empty');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      if (fileInputRef.current) fileInputRef.current.value = '';
      toast.error('Image exceeds 5 MB limit');
      return;
    }

    setSelectedImage(file);
    setImagePreview(null);
    setSelectedMode('image');
    const reader = new FileReader();
    reader.onerror = () => {
      setImagePreview(null);
      toast.error('Failed to preview image');
    };
    reader.onload = (e) => setImagePreview((e.target?.result as string) || null);
    reader.readAsDataURL(file);
    toast.success(`Attached ${file.name}`);
  };

  const handleClearImage = useCallback(() => {
    setSelectedImage(null);
    setImagePreview(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
    setSelectedMode((prev) => (prev === 'image' ? 'auto' : prev));
  }, []);

  const handleClearAll = useCallback(() => {
    setOmnibarText('');
    setSelectedImage(null);
    setImagePreview(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
    setResult(null);
    setRequestId(null);
    setImageMeta(null);
    setFeedbackSent(null);
    setSubmittedText('');
    setCopied(false);
    setSelectedMode('auto');
  }, []);

  const loadPreset = (preset: (typeof PRESETS)[0]) => {
    handleClearImage();
    setOmnibarText(preset.value);
    setSelectedMode(preset.type);
    setResult(null);
    setRequestId(null);
    setImageMeta(null);
    setFeedbackSent(null);
    setSubmittedText('');
    setCopied(false);
    toast.success(`Loaded ${preset.label}`);
    omnibarRef.current?.focus();
  };

  const copyResult = useCallback(async () => {
    if (!result) return;
    const text = `PhishGuard Assessment Report\nVerdict: ${VERDICT_LABELS[result.verdict]}\nRisk Score: ${result.risk_score}/100\nConfidence: ${Math.round(result.confidence * 100)}%\nSurface: ${result.analysis_type}\nLatency: ${result.processing_time_ms}ms\nRules Fired: ${result.fired_rules.length}\nSHA-256: ${result.input_hash}`;
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Clipboard unavailable');
      }
      await navigator.clipboard.writeText(text);
      setCopied(true);
      toast.success('Report copied');
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error('Unable to copy to clipboard');
    }
  }, [result]);

  const copyText = async (txt: string, label: string) => {
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Clipboard unavailable');
      }
      await navigator.clipboard.writeText(txt);
      toast.success(`${label} copied`);
    } catch {
      toast.error('Unable to copy to clipboard');
    }
  };

  const threatAttributions = result?.xai_attribution?.filter((x) => x.category === 'threat') || [];
  const trustAttributions = result?.xai_attribution?.filter((x) => x.category === 'trust') || [];

  return (
    <div className="space-y-6 animate-in">
      {isLoading && <LoadingOverlay message="Running threat inspection pipeline..." />}

      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-medium tracking-tight text-ink-lightText dark:text-ink-text">Threat detection</h1>
          <p className="text-sm text-ink-lightSecondary dark:text-ink-secondary mt-1">Inspect URLs, SMS or email lures, and QR code screenshots</p>
        </div>
        <div className="text-xs font-mono text-ink-lightMuted dark:text-ink-muted">Regulatory whitelist: .bank.in / .gov.in / .sbi</div>
      </div>

      <div>
        <div
          onDragOver={(e) => { e.preventDefault(); setIsDragOver(true); }}
          onDragLeave={() => setIsDragOver(false)}
          onDrop={(e) => { e.preventDefault(); setIsDragOver(false); if (e.dataTransfer.files?.[0]) handleImageSelect(e.dataTransfer.files[0]); }}
          className={`omnibar ${isFocused ? 'omnibar-focus' : ''} ${isDragOver ? 'border-accent dark:border-accent-dark' : ''}`}
        >
          <div className="px-4 py-3 border-b flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <span className="text-xs text-ink-lightMuted dark:text-ink-muted mr-1">Mode</span>
              <div className="inline-flex items-center p-1 rounded-md bg-ink-lightRaised dark:bg-ink-raised border text-xs">
                {(['auto', 'url', 'message', 'image'] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setSelectedMode(mode)}
                    className={`px-2.5 py-1 rounded-xs font-medium transition-colors duration-150 ease-unslop ${
                      selectedMode === mode ? 'bg-ink-lightCard dark:bg-ink-card text-ink-lightText dark:text-ink-text shadow-sm' : 'text-ink-lightSecondary dark:text-ink-secondary hover:text-ink-lightText dark:hover:text-ink-text'
                    }`}
                  >
                    {{ auto: 'Auto', url: 'URL', message: 'Message', image: 'QR code' }[mode]}
                  </button>
                ))}
              </div>
            </div>

            <div className="inline-flex items-center gap-2 text-xs text-ink-lightSecondary dark:text-ink-secondary">
              {effectiveType === 'url' && <Globe className="w-4 h-4 text-ink-lightMuted dark:text-ink-muted" strokeWidth={1.5} />}
              {effectiveType === 'message' && <MessageSquare className="w-4 h-4 text-ink-lightMuted dark:text-ink-muted" strokeWidth={1.5} />}
              {effectiveType === 'image' && <QrCode className="w-4 h-4 text-ink-lightMuted dark:text-ink-muted" strokeWidth={1.5} />}
              <span className="font-mono">{effectiveType === 'url' ? 'URL inspection' : effectiveType === 'message' ? 'Message NLP' : 'QR image scan'}</span>
            </div>
          </div>

          <div className="p-5 space-y-4">
            {selectedImage && (
              <div className="p-3 rounded-md bg-ink-lightRaised dark:bg-ink-raised border flex items-center justify-between gap-4">
                <div className="flex items-center gap-3 min-w-0">
                  {imagePreview ? (
                    <img src={imagePreview} alt="Uploaded QR target" className="w-12 h-12 shrink-0 object-contain rounded-xs bg-ink-lightCard dark:bg-ink-deepest border p-1" />
                  ) : (
                    <div className="w-12 h-12 shrink-0 rounded-xs bg-ink-lightCard dark:bg-ink-deepest border p-1 flex items-center justify-center text-ink-lightMuted dark:text-ink-muted" aria-hidden="true">
                      <QrCode className="w-6 h-6" strokeWidth={1.5} />
                    </div>
                  )}
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-medium text-sm text-ink-lightText dark:text-ink-text truncate">{selectedImage.name}</span>
                      <span className="text-xs font-mono text-risk-safe dark:text-risk-safeDark shrink-0">Ready</span>
                    </div>
                    <p className="text-xs text-ink-lightMuted dark:text-ink-muted font-mono tabular-nums mt-0.5">{(selectedImage.size / 1024).toFixed(1)} KB</p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleClearImage}
                  aria-label="Remove attached image"
                  className="p-1.5 rounded-xs text-ink-lightMuted dark:text-ink-muted hover:text-risk-phishing shrink-0"
                >
                  <X className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
                </button>
              </div>
            )}

            <textarea
              ref={omnibarRef}
              aria-label="URL, message, or QR context input"
              rows={effectiveType === 'message' || omnibarText.length > 80 ? 4 : 2}
              value={omnibarText}
              onChange={(e) => setOmnibarText(e.target.value)}
              onFocus={() => setIsFocused(true)}
              onBlur={() => setIsFocused(false)}
              onKeyDown={(e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); handleExecute(); } }}
              placeholder={
                effectiveType === 'image'
                  ? 'Optional context for the attached QR image'
                  : effectiveType === 'message'
                  ? 'Paste SMS, bank alert, electricity disconnect notice, or prize message'
                  : 'Paste URL or hostname, e.g. https://onlinesbi.sbi.bank.in/'
              }
              className="w-full bg-transparent text-ink-lightText dark:text-ink-text placeholder:text-ink-lightMuted dark:placeholder:text-ink-muted text-sm sm:text-base focus:outline-none resize-none leading-relaxed"
              disabled={isLoading}
            />

            {effectiveType === 'message' && (
              <label className="flex items-center gap-2 text-xs text-ink-lightSecondary dark:text-ink-secondary cursor-pointer select-none">
                <input type="checkbox" checked={extractUrls} onChange={(e) => setExtractUrls(e.target.checked)} className="rounded-xs border text-accent w-4 h-4" />
                <span>Extract embedded URLs and check against threat feeds</span>
              </label>
            )}
          </div>

          <div className="px-4 py-3 bg-ink-lightBg/60 dark:bg-ink-deepest/60 border-t flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <input ref={fileInputRef} type="file" accept="image/*" className="hidden" onChange={(e) => e.target.files?.[0] && handleImageSelect(e.target.files[0])} />
              <button type="button" onClick={() => fileInputRef.current?.click()} className="btn-outline h-8 px-3 text-xs">
                <Upload className="w-4 h-4 text-ink-lightMuted dark:text-ink-muted" strokeWidth={1.5} />
                <span>Attach QR image</span>
              </button>
              <span className="hidden sm:inline-flex items-center gap-1 text-xs font-mono text-ink-lightMuted dark:text-ink-muted">
                <kbd className="px-1.5 py-0.5 rounded-xs bg-ink-lightRaised dark:bg-ink-raised border text-[11px]">Ctrl</kbd>
                <span>+</span>
                <kbd className="px-1.5 py-0.5 rounded-xs bg-ink-lightRaised dark:bg-ink-raised border text-[11px]">Enter</kbd>
              </span>
            </div>

            <div className="flex items-center gap-2">
              {(omnibarText || selectedImage || result) && (
                <button type="button" onClick={handleClearAll} className="btn-ghost h-8 text-xs">
                  <RotateCcw className="w-3.5 h-3.5" strokeWidth={1.5} /><span>Clear</span>
                </button>
              )}
              <button type="button" onClick={handleExecute} disabled={isLoading || (!omnibarText.trim() && !selectedImage)} className="btn-primary h-9 px-4 text-sm">
                <Shield className="w-4 h-4" strokeWidth={1.5} /><span>Inspect</span><ArrowRight className="w-3.5 h-3.5" strokeWidth={1.5} />
              </button>
            </div>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-xs text-ink-lightMuted dark:text-ink-muted mr-1">Samples</span>
          {PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => loadPreset(preset)}
              className="inline-flex items-center gap-2 px-2.5 h-7 rounded-md border bg-ink-lightCard dark:bg-ink-card hover:bg-ink-lightRaised dark:hover:bg-ink-raised text-xs text-ink-lightSecondary dark:text-ink-secondary hover:text-ink-lightText dark:hover:text-ink-text transition-colors duration-150 ease-unslop"
            >
              <span>{preset.label}</span>
              <span className={`text-[11px] font-mono ${preset.variant === 'safe' ? 'text-risk-safe dark:text-risk-safeDark' : 'text-risk-phishing dark:text-risk-phishingDark'}`}>{preset.tag}</span>
            </button>
          ))}
        </div>
      </div>

      {result && (
        <div className="space-y-4 pt-2 animate-in" aria-live="polite">
          {result.threat_intel_match && (
            <div className="p-4 rounded-xl bg-ink-lightCard dark:bg-ink-card border border-risk-phishing/30 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <Flame className="w-4 h-4 text-risk-phishing dark:text-risk-phishingDark shrink-0" strokeWidth={1.5} />
                <div>
                  <h4 className="font-medium text-sm">Matched known malicious threat feed</h4>
                  <p className="text-xs font-mono text-ink-lightSecondary dark:text-ink-secondary mt-0.5">{result.threat_intel_match.feed} · {result.threat_intel_match.indicator}</p>
                </div>
              </div>
              <span className="text-xs font-mono font-medium text-risk-phishing dark:text-risk-phishingDark">Confirmed threat</span>
            </div>
          )}

          {result.official_brand_verified && (
            <div className="p-4 rounded-xl bg-ink-lightCard dark:bg-ink-card border border-risk-safe/30 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <CheckCircle2 className="w-4 h-4 text-risk-safe dark:text-risk-safeDark shrink-0" strokeWidth={1.5} />
                <div>
                  <h4 className="font-medium text-sm">Official regulatory domain verified ({result.verified_brand_name || 'Authenticated institution'})</h4>
                  <p className="text-xs text-ink-lightSecondary dark:text-ink-secondary mt-0.5">Registered under .bank.in, .gov.in, or official brand registry (-40.0 trust weight)</p>
                </div>
              </div>
              <span className="text-xs font-mono font-medium text-risk-safe dark:text-risk-safeDark">Verified safe</span>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="card lg:col-span-2">
              <div className="card-header">
                <div className="flex items-center gap-2.5">
                  <Shield className="w-4 h-4 text-ink-lightMuted dark:text-ink-muted" strokeWidth={1.5} />
                  <div>
                    <h3 className="text-sm font-medium">Threat assessment</h3>
                    <p className="text-xs font-mono tabular-nums text-ink-lightMuted dark:text-ink-muted">Model {result.model_version} · {result.processing_time_ms}ms</p>
                  </div>
                </div>
                <button type="button" onClick={copyResult} className="btn-outline h-8 px-3 text-xs">
                  {copied ? <Check className="w-3.5 h-3.5 text-risk-safe" strokeWidth={1.5} /> : <Copy className="w-3.5 h-3.5 text-ink-lightMuted" strokeWidth={1.5} />}
                  <span>{copied ? 'Copied' : 'Copy report'}</span>
                </button>
              </div>
              <div className="card-body">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 items-center">
                  <div className="flex flex-col items-center justify-center p-4 rounded-lg bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                    <RiskGauge score={result.risk_score} size={150} />
                    <span className="text-xs text-ink-lightMuted dark:text-ink-muted mt-2">Risk index</span>
                  </div>
                  <div className="sm:col-span-2 min-w-0 space-y-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`px-2.5 py-1 rounded-xs text-xs font-medium border ${
                        result.verdict === 'phishing' ? 'bg-risk-phishing/10 text-risk-phishing dark:text-risk-phishingDark border-risk-phishing/25'
                        : result.verdict === 'suspicious' ? 'bg-risk-suspicious/10 text-risk-suspicious dark:text-risk-suspiciousDark border-risk-suspicious/25'
                        : 'bg-risk-safe/10 text-risk-safe dark:text-risk-safeDark border-risk-safe/25'
                      }`}>{VERDICT_LABELS[result.verdict]}</span>
                      {result.scam_subtype && <span className="px-2.5 py-1 rounded-xs text-xs font-medium bg-ink-lightRaised dark:bg-ink-raised border">{SCAM_SUBTYPE_LABELS[result.scam_subtype] || result.scam_subtype}</span>}
                    </div>
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                      <div className="p-3 rounded-lg bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                        <span className="text-xs text-ink-lightMuted dark:text-ink-muted block">Confidence</span>
                        <span className="text-2xl font-medium tabular-nums mt-1 block">{Math.round(result.confidence * 100)}%</span>
                      </div>
                      <div className="p-3 rounded-lg bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                        <span className="text-xs text-ink-lightMuted dark:text-ink-muted block">Rules fired</span>
                        <span className="text-2xl font-medium tabular-nums mt-1 block">{result.fired_rules.length}</span>
                      </div>
                      <div className="col-span-2 sm:col-span-1 p-3 rounded-lg bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                        <span className="text-xs text-ink-lightMuted dark:text-ink-muted block">Surface</span>
                        <span className="text-sm font-mono font-medium mt-2 block">{result.analysis_type}</span>
                      </div>
                    </div>
                    <div className="px-3 py-2 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border flex items-center justify-between gap-2 text-xs font-mono">
                      <span className="text-ink-lightMuted dark:text-ink-muted shrink-0">SHA-256</span>
                      <span className="text-ink-lightSecondary dark:text-ink-secondary truncate">{result.input_hash}</span>
                      <button
                        type="button"
                        onClick={() => copyText(result.input_hash, 'SHA-256 hash')}
                        aria-label="Copy SHA-256 hash"
                        className="text-ink-lightMuted hover:text-ink-lightText shrink-0"
                      >
                        <Copy className="w-3.5 h-3.5" strokeWidth={1.5} />
                      </button>
                    </div>
                    {imageMeta && (imageMeta.ocrDetected || imageMeta.upiDetails || imageMeta.decodedPayload) && (
                      <div className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border space-y-1.5 text-xs">
                        {imageMeta.upiDetails && (
                          <div className="font-mono break-words">
                            <span className="font-semibold">UPI Intent QR:</span> VPA <span className="font-semibold break-all">{imageMeta.upiDetails.payee_vpa || 'N/A'}</span>
                            {imageMeta.upiDetails.amount ? ` · Rs ${imageMeta.upiDetails.amount}` : ''}
                            {imageMeta.upiDetails.note ? ` · "${imageMeta.upiDetails.note}"` : ''}
                          </div>
                        )}
                        {imageMeta.decodedPayload && !imageMeta.upiDetails && (
                          <div className="font-mono break-all" title={imageMeta.decodedPayload}><span className="font-semibold">QR Payload:</span> {imageMeta.decodedPayload}</div>
                        )}
                        {imageMeta.ocrDetected && imageMeta.ocrText && (
                          <div className="min-w-0 break-words"><span className="font-semibold">Screenshot OCR Text:</span> <span className="font-mono break-words text-ink-lightSecondary dark:text-ink-secondary">{imageMeta.ocrText}</span></div>
                        )}
                      </div>
                    )}
                    {requestId && (
                      <div className="pt-1 flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className="text-ink-lightMuted dark:text-ink-muted">
                          {feedbackSent ? `Analyst feedback recorded: ${feedbackSent}` : 'Verify verdict accuracy:'}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={feedbackMutation.isPending || !!feedbackSent}
                            onClick={() => feedbackMutation.mutate({ reqId: requestId, label: result.verdict })}
                            className="px-2.5 py-1 rounded-md border bg-ink-lightCard dark:bg-ink-card hover:bg-ink-lightRaised dark:hover:bg-ink-raised disabled:opacity-50"
                          >
                            Accurate
                          </button>
                          <button
                            type="button"
                            disabled={feedbackMutation.isPending || !!feedbackSent}
                            onClick={() => feedbackMutation.mutate({ reqId: requestId, label: result.verdict === 'safe' ? 'phishing' : 'safe' })}
                            className="px-2.5 py-1 rounded-md border bg-ink-lightCard dark:bg-ink-card hover:bg-ink-lightRaised dark:hover:bg-ink-raised disabled:opacity-50"
                          >
                            {result.verdict === 'safe' ? 'Flag missed threat' : 'Flag false positive'}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <div className="flex items-center gap-2"><Database className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Threat telemetry</h3></div>
              </div>
              <div className="card-body space-y-2.5 text-xs">
                <div className="flex items-center justify-between p-2.5 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                  <span className="text-ink-lightSecondary dark:text-ink-secondary">Authority</span>
                  <span className={`font-mono font-medium ${result.official_brand_verified ? 'text-risk-safe dark:text-risk-safeDark' : 'text-ink-lightMuted'}`}>{result.official_brand_verified ? 'Verified' : 'Unverified'}</span>
                </div>
                <div className="flex items-center justify-between p-2.5 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                  <span className="text-ink-lightSecondary dark:text-ink-secondary">Feed match</span>
                  <span className={`font-mono font-medium ${result.threat_intel_match ? 'text-risk-phishing dark:text-risk-phishingDark' : 'text-risk-safe dark:text-risk-safeDark'}`}>{result.threat_intel_match ? 'Hit' : 'Clean'}</span>
                </div>
                <div className="flex items-center justify-between p-2.5 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                  <span className="text-ink-lightSecondary dark:text-ink-secondary">Brand</span>
                  <span className="font-medium">{result.verified_brand_name || result.extracted_entities.brands[0] || 'None'}</span>
                </div>
                <div className="pt-2">
                  <a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer" className="btn-outline w-full h-9 text-xs">
                    <ExternalLink className="w-3.5 h-3.5 text-ink-lightMuted" strokeWidth={1.5} /><span>Report on cybercrime.gov.in</span>
                  </a>
                </div>
              </div>
            </div>

            {result.xai_attribution && result.xai_attribution.length > 0 && (
              <div className="card lg:col-span-2">
                <div className="card-header">
                  <div className="flex items-center gap-2"><FileCheck2 className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Explainable AI attribution</h3></div>
                </div>
                <div className="card-body">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <h4 className="text-xs font-medium text-risk-phishing dark:text-risk-phishingDark flex items-center gap-1.5"><AlertTriangle className="w-3.5 h-3.5" strokeWidth={1.5} />Threat factors</h4>
                      {threatAttributions.length === 0 ? (
                        <div className="p-3 rounded-md bg-ink-lightRaised/40 dark:bg-ink-raised/40 border text-xs text-ink-lightMuted">No threat factors detected</div>
                      ) : threatAttributions.map((item, idx) => (
                        <div key={idx} className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border border-risk-phishing/20 text-xs">
                          <div className="flex justify-between font-medium"><span>{item.name}</span><span className="font-mono tabular-nums text-risk-phishing">+{Math.round(item.impact * 100)}%</span></div>
                          <p className="text-ink-lightSecondary dark:text-ink-secondary mt-1">{item.description}</p>
                        </div>
                      ))}
                    </div>
                    <div className="space-y-2">
                      <h4 className="text-xs font-medium text-risk-safe dark:text-risk-safeDark flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.5} />Trust factors</h4>
                      {trustAttributions.length === 0 ? (
                        <div className="p-3 rounded-md bg-ink-lightRaised/40 dark:bg-ink-raised/40 border text-xs text-ink-lightMuted">No trust indicators registered</div>
                      ) : trustAttributions.map((item, idx) => (
                        <div key={idx} className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border border-risk-safe/20 text-xs">
                          <div className="flex justify-between font-medium"><span>{item.name}</span><span className="font-mono tabular-nums text-risk-safe">{Math.round(item.impact * 100)}%</span></div>
                          <p className="text-ink-lightSecondary dark:text-ink-secondary mt-1">{item.description}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            )}

            <div className="card">
              <div className="card-header">
                <div className="flex items-center gap-2"><FileSearch className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Extracted entities</h3></div>
              </div>
              <div className="card-body space-y-3 text-xs">
                {result.extracted_entities.urls.length > 0 && (
                  <div className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                    <div className="font-medium mb-1.5">URLs ({result.extracted_entities.urls.length})</div>
                    <ul className="space-y-1 font-mono">{result.extracted_entities.urls.map((u, i) => <li key={i} className="break-all text-ink-lightSecondary dark:text-ink-secondary">{u}</li>)}</ul>
                  </div>
                )}
                {result.extracted_entities.phone_numbers.length > 0 && (
                  <div className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                    <div className="font-medium mb-1.5">Phone numbers</div>
                    <div className="font-mono tabular-nums text-ink-lightSecondary dark:text-ink-secondary">{result.extracted_entities.phone_numbers.join(', ')}</div>
                  </div>
                )}
                {result.extracted_entities.email_addresses.length > 0 && (
                  <div className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                    <div className="font-medium mb-1.5">Emails / UPI VPAs ({result.extracted_entities.email_addresses.length})</div>
                    <div className="font-mono break-all text-ink-lightSecondary dark:text-ink-secondary">{result.extracted_entities.email_addresses.join(', ')}</div>
                  </div>
                )}
                {result.extracted_entities.money_amounts.length > 0 && (
                  <div className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                    <div className="font-medium mb-1.5">Money amounts</div>
                    <div className="font-mono tabular-nums text-ink-lightSecondary dark:text-ink-secondary">{result.extracted_entities.money_amounts.join(', ')}</div>
                  </div>
                )}
                {result.extracted_entities.otps.length > 0 && (
                  <div className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                    <div className="font-medium mb-1.5">OTP / PIN tokens</div>
                    <div className="font-mono tabular-nums text-ink-lightSecondary dark:text-ink-secondary">{result.extracted_entities.otps.join(', ')}</div>
                  </div>
                )}
                {result.extracted_entities.brands.length > 0 && (
                  <div className="p-3 rounded-md bg-ink-lightRaised/60 dark:bg-ink-raised/60 border">
                    <div className="font-medium mb-1.5">Brands</div>
                    <div className="flex flex-wrap gap-1.5">{result.extracted_entities.brands.map((b, i) => <span key={i} className="px-2 py-0.5 rounded-xs bg-ink-lightCard dark:bg-ink-card border">{b}</span>)}</div>
                  </div>
                )}
                {result.extracted_entities.urls.length === 0 &&
                  result.extracted_entities.phone_numbers.length === 0 &&
                  result.extracted_entities.email_addresses.length === 0 &&
                  result.extracted_entities.money_amounts.length === 0 &&
                  result.extracted_entities.otps.length === 0 &&
                  result.extracted_entities.brands.length === 0 && (
                    <p className="text-xs text-ink-lightMuted py-4 text-center">No entities extracted</p>
                  )}
              </div>
            </div>

            <div className="card lg:col-span-2">
              <div className="card-header">
                <div className="flex items-center gap-2"><Cpu className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Heuristic rules</h3></div>
                <span className="text-xs font-mono tabular-nums text-ink-lightMuted">{result.fired_rules.length} fired</span>
              </div>
              <div className="card-body space-y-2">
                {result.fired_rules.length === 0 ? (
                  <p className="text-xs text-ink-lightMuted py-4 text-center">No heuristic rules triggered</p>
                ) : result.fired_rules.map((rule, idx) => (
                  <div key={idx} className="p-3.5 rounded-lg bg-ink-lightRaised/50 dark:bg-ink-raised/50 border text-xs flex items-start justify-between gap-3">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <SeverityBadge severity={rule.severity} />
                      <div className="min-w-0 break-words">
                        <p className="font-medium break-words">{rule.name}</p>
                        <p className="text-ink-lightSecondary dark:text-ink-secondary mt-0.5 break-words">{rule.description}</p>
                        {rule.matched_value && <p className="font-mono text-ink-lightMuted mt-1 break-words">Token: {rule.matched_value}</p>}
                      </div>
                    </div>
                    <span className={`font-mono tabular-nums font-medium shrink-0 ${rule.weight < 0 ? 'text-risk-safe dark:text-risk-safeDark' : 'text-risk-phishing dark:text-risk-phishingDark'}`}>
                      {rule.weight > 0 ? `+${rule.weight.toFixed(1)}` : rule.weight.toFixed(1)}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <div className="flex items-center gap-2"><Hash className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Feature weights</h3></div>
                <span className="text-xs font-mono text-ink-lightMuted">ML</span>
              </div>
              <div className="card-body"><FeatureContributionChart contributions={result.top_features} height={230} /></div>
            </div>

            <div className="card lg:col-span-3">
              <div className="card-header flex-wrap gap-3">
                <div className="flex items-center gap-2"><Shield className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Recommended actions</h3></div>
                <div className="flex items-center gap-2">
                  <a href="tel:1930" className="btn-danger h-8 px-3 text-xs"><PhoneCall className="w-3.5 h-3.5" strokeWidth={1.5} /><span>Dial 1930</span></a>
                  <a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer" className="btn-outline h-8 px-3 text-xs"><ExternalLink className="w-3.5 h-3.5" strokeWidth={1.5} /><span>cybercrime.gov.in</span></a>
                </div>
              </div>
              <div className="card-body grid grid-cols-1 md:grid-cols-3 gap-4">
                {[...result.advice].sort((a, b) => a.priority - b.priority).map((item, idx) => (
                  <div key={idx} className="p-4 rounded-lg bg-ink-lightRaised/50 dark:bg-ink-raised/50 border space-y-1.5">
                    <div className="flex items-center gap-2">
                      <span className="w-5 h-5 rounded-xs bg-ink-lightCard dark:bg-ink-card border flex items-center justify-center text-xs font-mono tabular-nums font-medium">{item.priority}</span>
                      <h5 className="font-medium text-xs">{item.action}</h5>
                    </div>
                    <p className="text-xs text-ink-lightSecondary dark:text-ink-secondary leading-relaxed pl-7">{item.description}</p>
                  </div>
                ))}
              </div>
            </div>

            {result.analysis_type === 'message' && submittedText && (
              <div className="card lg:col-span-3">
                <div className="card-header"><h3 className="text-sm font-medium">Matched phrases in message</h3></div>
                <div className="card-body space-y-4">
                  <MessageHighlighter
                    text={submittedText}
                    suspiciousPhrases={result.fired_rules.filter((r) => r.matched_value).map((r) => ({ text: r.matched_value!, reason: r.description, severity: r.severity, startIndex: 0, endIndex: r.matched_value!.length }))}
                  />
                  <SuspiciousPhraseLegend phrases={result.fired_rules.filter((r) => r.matched_value).map((r) => ({ text: r.matched_value!, reason: r.description, severity: r.severity, startIndex: 0, endIndex: r.matched_value!.length }))} />
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default AnalyzePage;
