import { useEffect, useRef, useState } from 'react';

interface RiskGaugeProps {
  score: number;
  size?: number;
  showLabel?: boolean;
  animated?: boolean;
}

export function getGaugeBand(score: number): { label: string; lightColor: string; darkColor: string } {
  // Aligned strictly with backend rubric: 0-30 Safe, 31-60 Suspicious, 61-100 Phishing
  if (score > 60) {
    return { label: 'Phishing', lightColor: '#dc2626', darkColor: '#e5484d' };
  }
  if (score > 30) {
    return { label: 'Suspicious', lightColor: '#d97706', darkColor: '#f59e0b' };
  }
  return { label: 'Safe', lightColor: '#16a34a', darkColor: '#4cc38a' };
}

export function RiskGauge({ score, size = 180, showLabel = true, animated = true }: RiskGaugeProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const prevScoreRef = useRef(score);
  const [themeTick, setThemeTick] = useState(0);

  // Redraw immediately when light/dark class toggles on <html>
  useEffect(() => {
    const observer = new MutationObserver(() => setThemeTick((t) => t + 1));
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const width = rect.width || size;
    const height = rect.height || size;
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const centerX = width / 2;
    const centerY = height / 2;
    const radius = Math.max(Math.min(centerX, centerY) - 18, 24);
    const isDark = document.documentElement.classList.contains('dark');

    const drawGauge = (currentScore: number) => {
      ctx.clearRect(0, 0, width, height);

      ctx.beginPath();
      ctx.arc(centerX, centerY, radius, -Math.PI * 0.75, Math.PI * 0.75);
      ctx.strokeStyle = isDark ? '#1a1e28' : '#eceff4';
      ctx.lineWidth = 12;
      ctx.lineCap = 'round';
      ctx.stroke();

      const progress = Math.min(Math.max(currentScore / 100, 0), 1);
      const startAngle = -Math.PI * 0.75;
      const endAngle = startAngle + Math.PI * 1.5 * progress;
      const band = getGaugeBand(currentScore);
      const strokeColor = isDark ? band.darkColor : band.lightColor;

      if (progress > 0.005) {
        ctx.beginPath();
        ctx.arc(centerX, centerY, radius, startAngle, endAngle);
        ctx.strokeStyle = strokeColor;
        ctx.lineWidth = 12;
        ctx.lineCap = 'round';
        ctx.stroke();
      }

      ctx.fillStyle = isDark ? '#eef0f5' : '#111827';
      ctx.font = `500 ${radius * 0.52}px "IBM Plex Sans", system-ui, sans-serif`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(`${Math.round(currentScore)}`, centerX, centerY - 6);

      ctx.fillStyle = isDark ? '#7a8296' : '#6b7487';
      ctx.font = `400 ${radius * 0.16}px "JetBrains Mono", monospace`;
      ctx.fillText('of 100', centerX, centerY + radius * 0.24);

      if (showLabel) {
        ctx.font = `500 ${radius * 0.17}px "IBM Plex Sans", sans-serif`;
        ctx.fillStyle = strokeColor;
        ctx.fillText(band.label, centerX, centerY + radius * 0.48);
      }
    };

    const reduceMotion = typeof window !== 'undefined'
      && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    let rafId = 0;
    if (animated && !reduceMotion && prevScoreRef.current !== score) {
      const startScore = prevScoreRef.current;
      const targetScore = score;
      const duration = 420;
      const startTime = performance.now();

      const animate = (currentTime: number) => {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        drawGauge(startScore + (targetScore - startScore) * eased);
        if (progress < 1) rafId = requestAnimationFrame(animate);
        else prevScoreRef.current = targetScore;
      };
      rafId = requestAnimationFrame(animate);
    } else {
      drawGauge(score);
      prevScoreRef.current = score;
    }

    return () => {
      if (rafId) cancelAnimationFrame(rafId);
    };
  }, [score, size, animated, showLabel, themeTick]);

  const band = getGaugeBand(score);
  return (
    <div className="flex flex-col items-center">
      <canvas
        ref={canvasRef}
        width={size}
        height={size}
        role="img"
        className="w-full h-full max-w-[200px] aspect-square"
        aria-label={`Risk gauge showing ${Math.round(score)} out of 100 (${band.label})`}
      />
    </div>
  );
}

export default RiskGauge;
