import axios from 'axios';

const client = axios.create({
  baseURL: '/api/v1',
  timeout: 15000,
});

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
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return data;
  },

  analyzeBatch: async (items: Array<{ url?: string; message?: string }>) => {
    const { data } = await client.post('/analyze/batch', { items });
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
    const { data } = await client.get('/evaluation');
    return data;
  },
};
