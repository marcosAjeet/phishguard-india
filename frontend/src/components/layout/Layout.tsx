import { Outlet, NavLink, useLocation } from 'react-router-dom';
import { useState, useEffect, useRef } from 'react';
import { clsx } from 'clsx';
import {
  Shield, History, BarChart3, FileText, Brain, Info,
  Menu, X, Sun, Moon, Github, PhoneCall, ExternalLink,
} from 'lucide-react';
import { api } from '../../services/api';

const navigation = [
  { name: 'Inspect', href: '/analyze', icon: Shield },
  { name: 'History', href: '/history', icon: History },
  { name: 'Analytics', href: '/analytics', icon: BarChart3 },
  { name: 'Batch', href: '/batch', icon: FileText },
  { name: 'Models', href: '/model-dataset', icon: Brain },
  { name: 'About', href: '/about', icon: Info },
];

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function Layout({ children }: { children?: React.ReactNode } = {}) {
  const [isDark, setIsDark] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [emergencyModalOpen, setEmergencyModalOpen] = useState(false);
  const [backendReady, setBackendReady] = useState<boolean | null>(null);
  const location = useLocation();

  const mobileDrawerRef = useRef<HTMLElement>(null);
  const emergencyModalRef = useRef<HTMLDivElement>(null);
  const lastFocusRef = useRef<HTMLElement | null>(null);
  const wasOverlayOpenRef = useRef(false);

  useEffect(() => {
    let active = true;
    api.warmUp().then((ok) => {
      if (active) setBackendReady(ok);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const savedTheme = localStorage.getItem('theme');
    const prefersDark = window.matchMedia?.('(prefers-color-scheme: dark)')?.matches ?? false;
    const shouldBeDark = savedTheme ? savedTheme === 'dark' : prefersDark;
    setIsDark(shouldBeDark);
    document.documentElement.classList.toggle('dark', shouldBeDark);
  }, []);

  const toggleTheme = () => {
    const newTheme = !isDark;
    setIsDark(newTheme);
    localStorage.setItem('theme', newTheme ? 'dark' : 'light');
    document.documentElement.classList.toggle('dark', newTheme);
  };

  useEffect(() => {
    setMobileMenuOpen(false);
  }, [location]);

  useEffect(() => {
    return () => {
      document.body.style.overflow = '';
    };
  }, []);

  useEffect(() => {
    if (!mobileMenuOpen && !emergencyModalOpen) {
      if (wasOverlayOpenRef.current) {
        document.body.style.overflow = '';
        wasOverlayOpenRef.current = false;
        lastFocusRef.current?.focus();
        lastFocusRef.current = null;
      }
      return;
    }

    if (!wasOverlayOpenRef.current) {
      lastFocusRef.current =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      wasOverlayOpenRef.current = true;
      document.body.style.overflow = 'hidden';
    }

    const activeContainer = emergencyModalOpen
      ? emergencyModalRef.current
      : mobileDrawerRef.current;

    if (activeContainer) {
      const focusables = Array.from(
        activeContainer.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)
      );
      if (focusables.length > 0) {
        focusables[0].focus();
      } else {
        activeContainer.focus();
      }
    }

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMobileMenuOpen(false);
        setEmergencyModalOpen(false);
        return;
      }

      if (e.key === 'Tab') {
        const container = emergencyModalOpen
          ? emergencyModalRef.current
          : mobileDrawerRef.current;
        if (!container) return;

        const focusables = Array.from(
          container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)
        );
        if (focusables.length === 0) {
          e.preventDefault();
          container.focus();
          return;
        }

        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey) {
          if (
            document.activeElement === first ||
            !container.contains(document.activeElement)
          ) {
            e.preventDefault();
            last.focus();
          }
        } else if (
          document.activeElement === last ||
          !container.contains(document.activeElement)
        ) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [mobileMenuOpen, emergencyModalOpen]);

  return (
    <div className="min-h-screen bg-ink-lightBg dark:bg-ink-bg text-ink-lightText dark:text-ink-text flex flex-col font-sans">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2 focus:rounded-md focus:bg-accent focus:text-white focus:text-xs focus:font-medium"
      >
        Skip to main content
      </a>
      <header className="sticky top-0 z-40 h-14 bg-ink-lightCard dark:bg-ink-deepest border-b">
        <div className="max-w-[1440px] mx-auto h-full px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4">
          <NavLink to="/analyze" className="flex items-center gap-2.5 shrink-0 text-ink-lightText dark:text-ink-text">
            <Shield className="w-5 h-5 text-accent dark:text-accent-dark" strokeWidth={1.75} aria-hidden="true" />
            <span className="text-base font-medium tracking-tight">PhishGuard</span>
          </NavLink>

          <nav className="hidden lg:flex items-center gap-1" aria-label="Main navigation">
            {navigation.map((item) => {
              const Icon = item.icon;
              const isActive = location.pathname === item.href;
              return (
                <NavLink
                  key={item.name}
                  to={item.href}
                  className={clsx(
                    'flex items-center gap-2 px-3 h-8 rounded-md text-sm font-medium select-none transition-colors duration-150 ease-unslop',
                    isActive
                      ? 'bg-ink-lightRaised dark:bg-ink-raised text-ink-lightText dark:text-ink-text border'
                      : 'text-ink-lightSecondary dark:text-ink-secondary hover:text-ink-lightText dark:hover:text-ink-text hover:bg-ink-lightRaised/60 dark:hover:bg-ink-raised/60 border border-transparent'
                  )}
                  aria-current={isActive ? 'page' : undefined}
                >
                  <Icon className={clsx('w-4 h-4 shrink-0', isActive ? 'text-ink-lightText dark:text-ink-text' : 'text-ink-lightMuted dark:text-ink-muted')} strokeWidth={1.5} aria-hidden="true" />
                  <span>{item.name}</span>
                </NavLink>
              );
            })}
          </nav>

          <div className="flex items-center gap-2 shrink-0">
            <span className="hidden xl:inline-flex items-center gap-2 px-2.5 h-8 text-xs font-mono tabular-nums text-ink-lightMuted dark:text-ink-muted">
              <span
                className={clsx(
                  'w-1.5 h-1.5 rounded-full',
                  backendReady === null
                    ? 'bg-risk-suspicious dark:bg-risk-suspiciousDark animate-pulse'
                    : 'bg-risk-safe dark:bg-risk-safeDark'
                )}
                aria-hidden="true"
              />
              {backendReady === null ? 'Waking backend...' : 'Hybrid ML + Rules'}
            </span>

            <button
              type="button"
              onClick={() => setEmergencyModalOpen(true)}
              className="inline-flex items-center gap-1.5 px-2 sm:px-3 h-8 rounded-md text-xs font-medium border text-ink-lightSecondary dark:text-ink-secondary hover:text-ink-lightText dark:hover:text-ink-text hover:bg-ink-lightRaised dark:hover:bg-ink-raised transition-colors duration-150 ease-unslop"
              title="National Cyber Crime Helpline 1930"
              aria-label="Helpline 1930"
              aria-haspopup="dialog"
              aria-expanded={emergencyModalOpen}
            >
              <PhoneCall className="w-3.5 h-3.5 text-risk-phishing dark:text-risk-phishingDark shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <span className="sm:hidden text-[11px] font-mono">1930</span>
              <span className="hidden sm:inline">Helpline 1930</span>
            </button>

            <button
              type="button"
              onClick={toggleTheme}
              className="w-8 h-8 rounded-md flex items-center justify-center border text-ink-lightSecondary dark:text-ink-secondary hover:text-ink-lightText dark:hover:text-ink-text hover:bg-ink-lightRaised dark:hover:bg-ink-raised transition-colors duration-150 ease-unslop"
              aria-label={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
            >
              {isDark ? <Sun className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" /> : <Moon className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />}
            </button>

            <a
              href="https://github.com/marcosAjeet/phishguard-india"
              target="_blank"
              rel="noopener noreferrer"
              className="hidden md:flex w-8 h-8 rounded-md items-center justify-center border text-ink-lightSecondary dark:text-ink-secondary hover:text-ink-lightText dark:hover:text-ink-text hover:bg-ink-lightRaised dark:hover:bg-ink-raised transition-colors duration-150 ease-unslop"
              aria-label="GitHub Repository"
            >
              <Github className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
            </a>

            <button
              type="button"
              className="lg:hidden w-8 h-8 rounded-md flex items-center justify-center border text-ink-lightSecondary dark:text-ink-secondary"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              aria-controls="mobile-nav-drawer"
              aria-expanded={mobileMenuOpen}
            >
              {mobileMenuOpen ? <X className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" /> : <Menu className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />}
            </button>
          </div>
        </div>
      </header>

      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-modal="true" aria-labelledby="mobile-nav-title">
          <div className="fixed inset-0 bg-black/50" onClick={() => setMobileMenuOpen(false)} aria-hidden="true" />
          <aside
            id="mobile-nav-drawer"
            ref={mobileDrawerRef}
            tabIndex={-1}
            className="fixed inset-y-0 right-0 w-72 max-w-[85vw] overflow-y-auto bg-ink-lightCard dark:bg-ink-card border-l p-5 flex flex-col justify-between"
          >
            <div>
              <div className="flex items-center justify-between pb-4 border-b">
                <div className="flex items-center gap-2.5">
                  <Shield className="w-4 h-4 text-accent dark:text-accent-dark" strokeWidth={1.75} aria-hidden="true" />
                  <span id="mobile-nav-title" className="font-medium text-sm">PhishGuard</span>
                </div>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close navigation menu"
                  className="w-8 h-8 rounded-md flex items-center justify-center text-ink-lightMuted dark:text-ink-muted"
                >
                  <X className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
                </button>
              </div>
              <nav className="mt-4 space-y-1" aria-label="Mobile navigation">
                {navigation.map((item) => {
                  const Icon = item.icon;
                  const isActive = location.pathname === item.href;
                  return (
                    <NavLink
                      key={item.name}
                      to={item.href}
                      onClick={() => setMobileMenuOpen(false)}
                      aria-current={isActive ? 'page' : undefined}
                      className={clsx(
                        'flex items-center gap-2.5 px-3 h-9 rounded-md text-sm font-medium transition-colors duration-150 ease-unslop',
                        isActive ? 'bg-ink-lightRaised dark:bg-ink-raised text-ink-lightText dark:text-ink-text border' : 'text-ink-lightSecondary dark:text-ink-secondary'
                      )}
                    >
                      <Icon className="w-4 h-4 shrink-0" strokeWidth={1.5} aria-hidden="true" />
                      <span>{item.name}</span>
                    </NavLink>
                  );
                })}
              </nav>
            </div>
            <div className="pt-4 border-t">
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  setEmergencyModalOpen(true);
                }}
                className="flex items-center justify-center gap-2 w-full h-9 rounded-md border text-xs font-medium text-risk-phishing dark:text-risk-phishingDark hover:bg-ink-lightRaised dark:hover:bg-ink-raised"
              >
                <PhoneCall className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                <span>Emergency response (1930)</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {emergencyModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-labelledby="emergency-modal-title">
          <div className="fixed inset-0 bg-black/50" onClick={() => setEmergencyModalOpen(false)} aria-hidden="true" />
          <div
            ref={emergencyModalRef}
            tabIndex={-1}
            className="relative w-full max-w-md rounded-xl bg-ink-lightCard dark:bg-ink-card border shadow-lg p-6"
          >
            <div className="flex items-center justify-between pb-4 border-b">
              <div>
                <h3 id="emergency-modal-title" className="text-base font-medium">Emergency response</h3>
                <p className="text-xs text-ink-lightMuted dark:text-ink-muted mt-0.5">National Cyber Crime Reporting Portal</p>
              </div>
              <button
                type="button"
                onClick={() => setEmergencyModalOpen(false)}
                aria-label="Close emergency response modal"
                className="w-8 h-8 rounded-md flex items-center justify-center text-ink-lightMuted dark:text-ink-muted"
              >
                <X className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
              </button>
            </div>
            <div className="py-4 space-y-3">
              <p className="text-xs text-ink-lightSecondary dark:text-ink-secondary leading-relaxed p-3 rounded-md bg-ink-lightRaised dark:bg-ink-raised border">
                Golden hour protocol: reporting unauthorized transfers within 2–3 hours helps freeze beneficiary accounts before cash-out.
              </p>
              <a href="tel:1930" className="flex items-center justify-between p-3 rounded-md bg-risk-phishing dark:bg-risk-phishingDark text-white text-sm font-medium">
                <span className="flex items-center gap-2"><PhoneCall className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />Dial helpline 1930</span>
                <span className="text-xs font-mono opacity-90">Toll-free 24x7</span>
              </a>
              <a href="https://cybercrime.gov.in" target="_blank" rel="noopener noreferrer" className="flex items-center justify-between p-3 rounded-md bg-ink-lightRaised dark:bg-ink-raised border text-xs font-medium">
                <span className="flex items-center gap-2"><ExternalLink className="w-4 h-4 text-ink-lightMuted dark:text-ink-muted" strokeWidth={1.5} aria-hidden="true" />Report on cybercrime.gov.in</span>
                <ExternalLink className="w-3.5 h-3.5 text-ink-lightMuted dark:text-ink-muted" strokeWidth={1.5} aria-hidden="true" />
              </a>
            </div>
            <button type="button" onClick={() => setEmergencyModalOpen(false)} className="btn-outline w-full h-9 text-xs">Close</button>
          </div>
        </div>
      )}

      <main id="main-content" tabIndex={-1} className="flex-1 max-w-[1440px] w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8 focus:outline-none" role="main">
        {children || <Outlet />}
      </main>

      <footer className="border-t py-4 text-xs text-ink-lightMuted dark:text-ink-muted">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-3">
          <span>PhishGuard Threat Inspection Console</span>
          <div className="flex flex-wrap items-center justify-center gap-4 font-mono">
            <a href="https://github.com/JPCERTCC/phishurl-list" target="_blank" rel="noopener noreferrer" className="hover:text-ink-lightText dark:hover:text-ink-text">JPCERT/CC</a>
            <a href="https://urlhaus.abuse.ch" target="_blank" rel="noopener noreferrer" className="hover:text-ink-lightText dark:hover:text-ink-text">URLhaus</a>
            <a href="https://cybercrime.gov.in" target="_blank" rel="noopener noreferrer" className="hover:text-ink-lightText dark:hover:text-ink-text">cybercrime.gov.in</a>
          </div>
        </div>
      </footer>
    </div>
  );
}

export default Layout;
