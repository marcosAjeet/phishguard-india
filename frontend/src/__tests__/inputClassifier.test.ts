import { describe, it, expect } from 'vitest';
import { classifyOmnibarInput } from '../utils/inputClassifier';

describe('classifyOmnibarInput', () => {
  it('routes empty input to url', () => {
    expect(classifyOmnibarInput('')).toBe('url');
    expect(classifyOmnibarInput('   ')).toBe('url');
  });

  it('routes explicit scheme single-token URLs to url', () => {
    expect(classifyOmnibarInput('https://onlinesbi.sbi.bank.in/')).toBe('url');
    expect(classifyOmnibarInput('http://paypay.security-check.xyz/login')).toBe('url');
    expect(classifyOmnibarInput('ftp://files.example.com/setup')).toBe('url');
  });

  it('routes schemeless domains, scam-keyword URLs, subdomains, Punycode, IPv4, and localhost to url', () => {
    expect(classifyOmnibarInput('sbi-kyc-update.top/login')).toBe('url');
    expect(classifyOmnibarInput('hdfc-account-otp.xyz/verify?a=1')).toBe('url');
    expect(classifyOmnibarInput('onlinesbi.sbi.bank.in')).toBe('url');
    expect(classifyOmnibarInput('xn--pple-43d.com/login')).toBe('url');
    expect(classifyOmnibarInput('192.168.1.1:8080/kyc')).toBe('url');
    expect(classifyOmnibarInput('localhost:3000/analyze')).toBe('url');
  });

  it('routes schemeless URLs containing @ in path or query to url', () => {
    expect(classifyOmnibarInput('medium.com/@phisher/kyc-update')).toBe('url');
    expect(classifyOmnibarInput('youtube.com/@sbi_support')).toBe('url');
    expect(classifyOmnibarInput('evil.com/verify?email=victim@gmail.com')).toBe('url');
    expect(classifyOmnibarInput('192.168.1.1/verify?email=victim@gmail.com')).toBe('url');
    expect(classifyOmnibarInput('localhost:3000/@admin')).toBe('url');
  });

  it('disambiguates @ credential URLs vs plain email addresses', () => {
    expect(classifyOmnibarInput('https://sbi.co.in@evil.com/login')).toBe('url');
    expect(classifyOmnibarInput('sbi.co.in@evil.com/login')).toBe('url');
    expect(classifyOmnibarInput('sbi.co.in@evil.com')).toBe('url');
    expect(classifyOmnibarInput('hdfc.bank@evil.com')).toBe('url');
    expect(classifyOmnibarInput('paypal.com@evil.com')).toBe('url');
    expect(classifyOmnibarInput('user:pass@evil.com')).toBe('url');
    expect(classifyOmnibarInput('foo@bar.com')).toBe('message');
    expect(classifyOmnibarInput('alice.smith@gmail.com')).toBe('message');
    expect(classifyOmnibarInput('john.in@gmail.com')).toBe('message');
    expect(classifyOmnibarInput('alice.me@gmail.com')).toBe('message');
    expect(classifyOmnibarInput('support@sbi.co.in')).toBe('message');
  });

  it('routes multi-word text (even starting with a URL) and normal single words to message', () => {
    expect(classifyOmnibarInput('https://evil.com your KYC blocked')).toBe('message');
    expect(classifyOmnibarInput('hello')).toBe('message');
    expect(classifyOmnibarInput('urgent')).toBe('message');
    expect(classifyOmnibarInput('otp')).toBe('message');
    expect(classifyOmnibarInput('Rs.4999')).toBe('message');
    expect(classifyOmnibarInput('Dear customer, update KYC immediately')).toBe('message');
  });
});
