import { Shield, Code, BookOpen, Heart, Lock, Eye, PhoneCall, ExternalLink, Activity } from 'lucide-react';

export function AboutPage() {
  return (
    <div className="space-y-6 animate-in max-w-4xl">
      <div className="space-y-2">
        <div className="flex items-center gap-2.5">
          <Shield className="w-5 h-5 text-accent dark:text-accent-dark" strokeWidth={1.75} />
          <h1 className="text-2xl sm:text-3xl font-medium tracking-tight">PhishGuard India</h1>
        </div>
        <p className="text-sm text-ink-lightSecondary dark:text-ink-secondary max-w-2xl leading-relaxed">
          Phishing URL, social engineering message, and QR code inspection platform built for Indian banking users and security analysts.
        </p>
      </div>

      <div className="card p-5 border-l-2 border-l-risk-phishing dark:border-l-risk-phishingDark">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="flex items-start gap-3">
            <PhoneCall className="w-4 h-4 text-risk-phishing mt-0.5 shrink-0" strokeWidth={1.5} />
            <div>
              <h3 className="text-sm font-medium">National Cyber Crime Helpline: 1930</h3>
              <p className="text-xs text-ink-lightSecondary dark:text-ink-secondary mt-1 max-w-xl leading-relaxed">
                If unauthorized debit or UPI fraud occurred within the past 2–3 hours, dial 1930 or report on cybercrime.gov.in immediately.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <a href="tel:1930" className="btn-danger h-8 px-3 text-xs"><PhoneCall className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" /><span>Call 1930</span></a>
            <a href="https://cybercrime.gov.in" target="_blank" rel="noopener noreferrer" className="btn-outline h-8 px-3 text-xs"><ExternalLink className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" /><span>Portal</span></a>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><div className="flex items-center gap-2"><Activity className="w-4 h-4 text-ink-lightMuted" strokeWidth={1.5} /><h3 className="text-sm font-medium">Capabilities</h3></div></div>
        <div className="card-body grid grid-cols-1 sm:grid-cols-2 gap-3">
          {[
            { icon: Shield, title: 'Regulatory domain whitelist', desc: 'Validates .bank.in, .gov.in, and .sbi institutional domains.' },
            { icon: Code, title: 'Random Forest URL classifier', desc: 'Evaluates static lexical, entropy, and host features.' },
            { icon: Eye, title: 'Explainable attribution', desc: 'Separates threat risk factors from safety indicators.' },
            { icon: Lock, title: 'Hinglish NLP engine', desc: 'Covers 13 Indian fraud vectors including KYC, UPI, and utility scams.' },
            { icon: BookOpen, title: 'QR code inspection', desc: 'Extracts embedded payloads from QR screenshots via OpenCV.' },
            { icon: Heart, title: 'PII masking & privacy', desc: 'Masks phone numbers, emails, OTPs, and UPI IDs before SQLite storage.' },
          ].map((f) => (
            <div key={f.title} className="p-4 rounded-lg bg-ink-lightRaised/50 dark:bg-ink-raised/50 border flex items-start gap-3">
              <f.icon className="w-4 h-4 text-ink-lightMuted mt-0.5 shrink-0" strokeWidth={1.5} />
              <div>
                <h4 className="text-xs font-medium">{f.title}</h4>
                <p className="text-xs text-ink-lightSecondary dark:text-ink-secondary mt-1">{f.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default AboutPage;
