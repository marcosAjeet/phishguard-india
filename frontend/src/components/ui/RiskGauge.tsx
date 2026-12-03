import { useEffect, useRef } from 'react';

interface RiskGaugeProps {
  score: number;
  size?: number;
  showLabel?: boolean;
  animated?: boolean;
}

export function RiskGauge({ score, size = 180, showLabel = true, animated = true }: RiskGaugeProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const prevScoreRef = useRef(score);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;
    ctx.scale(dpr, dpr);

    const centerX = rect.width / 2;
    const centerY = rect.height / 2;
    const radius = Math.min(centerX, centerY) - 18;
    const isDark = document.documentElement.classList.contains('dark');

    const drawGauge = (currentScore: number) => {
      ctx.clearRect(0, 0, canvas.width / dpr, canvas.height / dpr);

      ctx.beginPath();
      ctx.arc(centerX, centerY, radius, -Math.PI * 0.75, Math.PI * 0.75);
      ctx.strokeStyle = isDark ? '#1a1e28' : '#eceff4';
      ctx.lineWidth = 12;
      ctx.lineCap = 'round';
      ctx.stroke();

      const progress = Math.min(Math.max(currentScore / 100, 0), 1);
      const startAngle = -Math.PI * 0.75;
      const endAngle = startAngle + Math.PI * 1.5 * progress;

      let strokeColor: string;
      if (currentScore >= 70) strokeColor = isDark ? '#e5484d' : '#dc2626';
      else if (currentScore >= 30) strokeColor = isDark ? '#f59e0b' : '#d97706';
      else strokeColor = isDark ? '#4cc38a' : '#16a34a';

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
      ctx.fillText(`of 100`, centerX, centerY + radius * 0.24);

      if (showLabel) {
        ctx.font = `500 ${radius * 0.17}px "IBM Plex Sans", sans-serif`;
        let label = 'Safe';
        let labelColor = isDark ? '#4cc38a' : '#16a34a';
        if (currentScore >= 70) {
          label = 'Phishing';
          labelColor = isDark ? '#e5484d' : '#dc2626';
        } else if (currentScore >= 30) {
          label = 'Suspicious';
          labelColor = isDark ? '#f59e0b' : '#d97706';
        }
        ctx.fillStyle = labelColor;
        ctx.fillText(label, centerX, centerY + radius * 0.48);
      }
    };

    if (animated && prevScoreRef.current !== score) {
      const startScore = prevScoreRef.current;
      const targetScore = score;
      const duration = 420;
      const startTime = performance.now();

      const animate = (currentTime: number) => {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        drawGauge(startScore + (targetScore - startScore) * eased);
        if (progress < 1) requestAnimationFrame(animate);
        else prevScoreRef.current = targetScore;
      };
      requestAnimationFrame(animate);
    } else {
      drawGauge(score);
      prevScoreRef.current = score;
    }
  }, [score, animated, showLabel]);

  return (
    <div className="flex flex-col items-center">
      <canvas
        ref={canvasRef}
        width={size}
        height={size}
        className="w-full h-full max-w-[200px] aspect-square"
        aria-label={`Risk gauge showing ${score} out of 100`}
      />
    </div>
  );
}

export default RiskGauge;
