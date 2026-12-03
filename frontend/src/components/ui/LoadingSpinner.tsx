export function LoadingSpinner({ size = 'md' }: { size?: 'sm' | 'md' | 'lg' }) {
  const sizes = { sm: 'w-4 h-4', md: 'w-6 h-6', lg: 'w-8 h-8' };
  return (
    <div className="flex items-center justify-center p-4">
      <div
        className={`${sizes[size]} border-2 border-ink-lightRaised dark:border-ink-raised border-t-accent dark:border-t-accent-dark rounded-full animate-spin`}
        role="status"
        aria-label="Loading"
      />
    </div>
  );
}

export function LoadingOverlay({ message = 'Processing...' }: { message?: string }) {
  return (
    <div className="card p-8 flex flex-col items-center justify-center gap-3 text-center">
      <LoadingSpinner size="lg" />
      <p className="text-xs font-mono text-ink-lightSecondary dark:text-ink-secondary">{message}</p>
    </div>
  );
}
