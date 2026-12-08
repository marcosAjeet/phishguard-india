import axios from 'axios';

const rawApiBase = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');
const apiBaseUrl = rawApiBase
  ? rawApiBase.endsWith('/api/v1')
    ? rawApiBase
    : `${rawApiBase}/api/v1`
  : '/api/v1';

const healthUrl = rawApiBase
  ? `${rawApiBase.replace(/\/api\/v1$/, '')}/health`
  : '/health';

const client = axios.create({
  baseURL: apiBaseUrl,
  timeout: 65000,
});

client.interceptors.response.use(
  (response) => {
    const ct = String(response.headers?.['content-type'] || '').toLowerCase();
    if (typeof response.data === 'string' || ct.includes('text/html')) {
      throw new Error('Backend API unavailable (set VITE_API_BASE_URL to your deployed FastAPI server).');
    }
    return response;
  },
  async (error) => {
    const cfg = error?.config as (typeof error.config & { __retried?: boolean }) | undefined;
    const status = error?.response?.status;
    const isColdStartRetryable =
      !error?.response ||
      error?.code === 'ECONNABORTED' ||
      status === 502 ||
      status === 503 ||
      status === 504;

    if (cfg && !cfg.__retried && isColdStartRetryable) {
      cfg.__retried = true;
      await new Promise((resolve) => setTimeout(resolve, 2500));
      return client.request(cfg);
    }
    return Promise.reject(error);
  }
);

interface ApiErrorPayload {
  detail?: string | Array<{ msg?: string }>;
  error?: { message?: string };
  message?: string;
}

export function getApiErrorMessage(error: unknown, fallback = 'Request failed'): string {
  if (axios.isAxiosError(error)) {
    const data = error.response?.data as ApiErrorPayload | undefined;
    if (typeof data?.detail === 'string' && data.detail.trim()) {
      return data.detail;
    }
    if (Array.isArray(data?.detail)) {
      const joined = data.detail
        .map((item) => item?.msg)
        .filter((msg): msg is string => typeof msg === 'string' && msg.trim().length > 0)
        .join('; ');
      if (joined) return joined;
    }
    if (typeof data?.error?.message === 'string' && data.error.message.trim()) {
      return data.error.message;
    }
    if (typeof data?.message === 'string' && data.message.trim()) {
      return data.message;
    }
    if (error.code === 'ECONNABORTED') {
      return 'Request timed out while waking backend server. Please try again in a few seconds.';
    }
    return error.message || fallback;
  }

  if (error instanceof Error && error.message.trim()) {
    return error.message;
  }

  return fallback;
}

export const api = {
  analyzeUrl: async (url: string, checkThreatIntel = true, saveHistory = true) => {
    const { data } = await client.post('/analyze/url', {
      url,
      check_threat_intel: checkThreatIntel,
      save_history: saveHistory,
    });
    return data;
  },

  analyzeMessage: async (text: string, extractUrls = true, saveHistory = true) => {
    const { data } = await client.post('/analyze/message', {
      text,
      extract_urls: extractUrls,
      save_history: saveHistory,
    });
    return data;
  },

  analyzeImage: async (file: File) => {
    const form = new FormData();
    form.append('file', file);
    const { data } = await client.post('/analyze/image', form, {
      timeout: 90000,
    });
    return data;
  },

  analyzeBatch: async (items: Array<{ url?: string; message?: string }>) => {
    const { data } = await client.post('/analyze/batch', { items }, {
      timeout: 120000,
    });
    return data;
  },

  getHistory: async (
    page = 1,
    pageSize = 20,
    filters?: { analysisType?: string; verdict?: string; search?: string }
  ) => {
    const { data } = await client.get('/history', {
      params: {
        page,
        page_size: pageSize,
        analysis_type: filters?.analysisType,
        verdict: filters?.verdict,
        search: filters?.search,
      },
    });
    return data;
  },

  deleteHistory: async (id: number) => {
    const { data } = await client.delete(`/history/${id}`);
    return data;
  },

  clearHistory: async () => {
    const { data } = await client.delete('/history');
    return data;
  },

  getStats: async (days = 30) => {
    const { data } = await client.get('/stats', { params: { days } });
    return data;
  },

  submitFeedback: async (requestId: string, trueLabel: 'safe' | 'suspicious' | 'phishing', notes?: string) => {
    const { data } = await client.post('/feedback', {
      request_id: requestId,
      true_label: trueLabel,
      notes,
    });
    return data;
  },

  getEvaluation: async () => {
    const { data } = await client.get('/evaluation', { timeout: 65000 });
    return data;
  },

  warmUp: async (): Promise<boolean> => {
    try {
      const res = await axios.get(healthUrl, { timeout: 75000 });
      return res.status === 200 && typeof res.data === 'object';
    } catch {
      return false;
    }
  },
};
