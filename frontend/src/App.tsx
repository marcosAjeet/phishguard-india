import { Routes, Route, Navigate } from 'react-router-dom';
import { Suspense, lazy } from 'react';
import { Layout } from './components/layout/Layout';
import { LoadingSpinner } from './components/ui/LoadingSpinner';

const AnalyzePage = lazy(() => import('./pages/AnalyzePage'));
const HistoryPage = lazy(() => import('./pages/HistoryPage'));
const AnalyticsPage = lazy(() => import('./pages/AnalyticsPage'));
const BatchPage = lazy(() => import('./pages/BatchPage'));
const ModelDatasetPage = lazy(() => import('./pages/ModelDatasetPage'));
const AboutPage = lazy(() => import('./pages/AboutPage'));

function PageWrapper({ children }: { children: React.ReactNode }) {
  return <Suspense fallback={<LoadingSpinner size="lg" />}>{children}</Suspense>;
}

export default function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Navigate to="/analyze" replace />} />
        <Route path="/analyze" element={<PageWrapper><AnalyzePage /></PageWrapper>} />
        <Route path="/history" element={<PageWrapper><HistoryPage /></PageWrapper>} />
        <Route path="/analytics" element={<PageWrapper><AnalyticsPage /></PageWrapper>} />
        <Route path="/batch" element={<PageWrapper><BatchPage /></PageWrapper>} />
        <Route path="/model-dataset" element={<PageWrapper><ModelDatasetPage /></PageWrapper>} />
        <Route path="/about" element={<PageWrapper><AboutPage /></PageWrapper>} />
        <Route path="*" element={<Navigate to="/analyze" replace />} />
      </Routes>
    </Layout>
  );
}
