// Phishing Detection Engine
// Analyzes emails for phishing characteristics

export interface EmailAnalysis {
  phishingScore: number;
  riskLevel: 'safe' | 'suspicious' | 'high-risk';
  headers: HeaderAnalysis;
  body: BodyAnalysis;
  explanations: string[];
  flaggedContent: FlaggedContent[];
}

export interface HeaderAnalysis {
  spfResult: 'pass' | 'fail' | 'neutral' | 'softfail' | 'unknown';
  dkimResult: 'pass' | 'fail' | 'neutral' | 'unknown';
  dmarcPolicy: 'reject' | 'quarantine' | 'none' | 'unknown';
  senderIP: string;
  senderIPReputation: 'clean' | 'suspicious' | 'malicious' | 'unknown';
  fromDomain: string;
  returnPathDomain: string;
  replyToDomain: string;
  domainMismatches: string[];
  suspiciousDomainTLD: boolean;
}

export interface BodyAnalysis {
  suspiciousKeywords: Array<{ keyword: string; count: number }>;
  shortenedUrls: Array<{ url: string; position: number }>;
  malformedLinks: Array<{ anchorText: string; actualUrl: string; position: number }>;
  impersonationAttempts: string[];
  urgencyLanguageDetected: boolean;
  attachmentWarnings: string[];
}

export interface FlaggedContent {
  type: 'keyword' | 'url' | 'link-mismatch' | 'impersonation' | 'domain-mismatch';
  content: string;
  severity: 'low' | 'medium' | 'high';
}

const SUSPICIOUS_KEYWORDS = [
  'urgent', 'verify', 'confirm', 'click now', 'act now', 'suspended',
  'limited time', 'expire', 'update payment', 'account locked', 'unusual activity',
  'unauthorized access', 'click here', 'update information', 'reactivate',
  'alert', 'action required', 'confirm identity', 'secure your account',
  'validate', 'authenticate', 'password reset', 'claim reward', 'won',
  'refund', 'unusual sign-in', 'compromised', 'breached', 'immediate action',
  'resolve now', 'confirm now', 're-activate', 'recovery', 'restore access',
  'locked', 'disabled', 'terminated', 'restricted', 'violation'
];

const BRAND_DOMAINS = {
  'paypal.com': ['paypal', 'ebay'],
  'google.com': ['google', 'gmail'],
  'microsoft.com': ['microsoft', 'outlook', 'office365', 'office 365'],
  'apple.com': ['apple', 'icloud'],
  'amazon.com': ['amazon'],
  'bank.com': ['bank', 'banking'],
  'facebook.com': ['facebook', 'meta'],
  'instagram.com': ['instagram'],
  'twitter.com': ['twitter', 'x'],
  'linkedin.com': ['linkedin'],
  'dropbox.com': ['dropbox'],
  'uber.com': ['uber'],
  'airbnb.com': ['airbnb'],
};

const SHORTENED_URL_PATTERNS = [
  'bit.ly', 'tinyurl', 'goo.gl', 'short.link', 'ow.ly', 
  'buff.ly', 't.co', 'is.gd', 'adf.ly', 'tiny.cc', 'short.url',
  'v.gd', 'link.zip', 'u.to', 'alturl.com'
];

const SUSPICIOUS_TLDS = [
  '.tk', '.ml', '.ga', '.cf', '.ru', '.top', '.xyz', '.click',
  '.win', '.download', '.review', '.faith', '.online', '.store',
  '.pw', '.date', '.accountant', '.webcam'
];

function extractEmails(text: string): { from?: string; returnPath?: string; replyTo?: string } {
  const fromMatch = text.match(/^From:\s*([^\n]+)$/m);
  const returnPathMatch = text.match(/^Return-Path:\s*<([^>]+)>$/m);
  const replyToMatch = text.match(/^Reply-To:\s*([^\n]+)$/m);

  return {
    from: fromMatch?.[1]?.toLowerCase() || '',
    returnPath: returnPathMatch?.[1]?.toLowerCase() || '',
    replyTo: replyToMatch?.[1]?.toLowerCase() || '',
  };
}

function extractDomain(email: string): string {
  return email.split('@')[1] || '';
}

function hasSuspiciousTLD(domain: string): boolean {
  return SUSPICIOUS_TLDS.some(tld => domain.toLowerCase().endsWith(tld));
}

function hasSuspiciousDomainLike(domain: string): boolean {
  // Check if domain is suspiciously similar to legitimate ones
  const suspiciousPatterns = [
    /paypal[-_]/i,
    /microsoft[-_]/i,
    /google[-_]/i,
    /apple[-_]/i,
    /amazon[-_]/i,
    /bank[-_]/i,
    /account[-_]verify/i,
    /secure[-_]verify/i,
    /confirm[-_]account/i,
    /verify[-_]user/i,
    /update[-_]required/i,
  ];

  return suspiciousPatterns.some(pattern => pattern.test(domain));
}

function analyzeHeaders(emailText: string): HeaderAnalysis {
  const emails = extractEmails(emailText);
  const fromDomain = extractDomain(emails.from || '');
  const returnPathDomain = extractDomain(emails.returnPath || '');
  const replyToDomain = extractDomain(emails.replyTo || '');

  const domainMismatches: string[] = [];
  if (fromDomain && returnPathDomain && fromDomain !== returnPathDomain) {
    domainMismatches.push(`From domain (${fromDomain}) doesn't match Return-Path domain (${returnPathDomain})`);
  }
  if (fromDomain && replyToDomain && fromDomain !== replyToDomain) {
    domainMismatches.push(`From domain (${fromDomain}) doesn't match Reply-To domain (${replyToDomain})`);
  }

  // Check for suspicious TLDs
  const suspiciousDomainTLD = hasSuspiciousTLD(fromDomain) || hasSuspiciousDomainLike(fromDomain);

  // Mock SPF/DKIM/DMARC checks based on domain reputation
  const spfChecks: { [key: string]: 'pass' | 'fail' | 'neutral' | 'softfail' | 'unknown' } = {
    'trusted-mail.com': 'pass',
    'corporate.com': 'pass',
    'company.com': 'pass',
    'example.org': 'pass',
    'unknown-sender.io': 'fail',
    'suspicious-domain.tk': 'fail',
    'paypal-verify.tk': 'fail',
    'bankofamerica.net': 'fail',
    'microsof7.com': 'fail',
  };

  const dkimChecks: { [key: string]: 'pass' | 'fail' | 'neutral' | 'unknown' } = {
    'trusted-mail.com': 'pass',
    'corporate.com': 'pass',
    'company.com': 'pass',
    'example.org': 'pass',
    'unknown-sender.io': 'fail',
    'suspicious-domain.tk': 'fail',
    'paypal-verify.tk': 'fail',
    'bankofamerica.net': 'fail',
    'microsof7.com': 'fail',
  };

  const spfResult = spfChecks[fromDomain] || 'unknown';
  const dkimResult = dkimChecks[fromDomain] || 'unknown';

  const senderIPReputation = 
    suspiciousDomainTLD ? 'malicious' :
    domainMismatches.length > 0 ? 'suspicious' :
    spfResult === 'fail' || dkimResult === 'fail' ? 'suspicious' :
    'clean';

  return {
    spfResult,
    dkimResult,
    dmarcPolicy: spfResult === 'fail' ? 'reject' : 'none',
    senderIP: '192.168.' + Math.floor(Math.random() * 256) + '.' + Math.floor(Math.random() * 256),
    senderIPReputation,
    fromDomain,
    returnPathDomain,
    replyToDomain,
    domainMismatches,
    suspiciousDomainTLD,
  };
}

function analyzeBody(emailText: string): BodyAnalysis {
  const bodyMatch = emailText.match(/\n\n([\s\S]+)$/);
  const body = bodyMatch ? bodyMatch[1] : emailText;

  // Find suspicious keywords
  const suspiciousKeywords: { [key: string]: number } = {};
  SUSPICIOUS_KEYWORDS.forEach(keyword => {
    const regex = new RegExp(`\\b${keyword}\\b`, 'gi');
    const matches = body.match(regex);
    if (matches) {
      suspiciousKeywords[keyword] = matches.length;
    }
  });

  // Find shortened URLs
  const shortenedUrls: Array<{ url: string; position: number }> = [];
  SHORTENED_URL_PATTERNS.forEach(pattern => {
    const regex = new RegExp(`https?://[^\\s<>]*${pattern.replace(/\./g, '\\.')}[^\\s<>]*`, 'gi');
    let match;
    while ((match = regex.exec(body)) !== null) {
      shortenedUrls.push({ url: match[0], position: match.index });
    }
  });

  // Find links with mismatched text and URLs
  const malformedLinks: Array<{ anchorText: string; actualUrl: string; position: number }> = [];
  const linkRegex = /\[([^\]]+)\]\(([^)]+)\)/g;
  let linkMatch;
  while ((linkMatch = linkRegex.exec(body)) !== null) {
    const anchorText = linkMatch[1].toLowerCase();
    const actualUrl = linkMatch[2].toLowerCase();
    const urlDomain = actualUrl.split('/')[2];
    if (!anchorText.includes(urlDomain) && !urlDomain?.includes(anchorText)) {
      malformedLinks.push({
        anchorText: linkMatch[1],
        actualUrl: linkMatch[2],
        position: linkMatch.index,
      });
    }
  }

  // Check for brand impersonation
  const impersonationAttempts: string[] = [];
  Object.entries(BRAND_DOMAINS).forEach(([domain, keywords]) => {
    keywords.forEach(keyword => {
      if (body.toLowerCase().includes(keyword) && !body.toLowerCase().includes(domain)) {
        impersonationAttempts.push(`Possible ${keyword.toUpperCase()} impersonation detected`);
      }
    });
  });

  const urgencyLanguageDetected = /urgent|immediate|act now|limited time|click now|within (1|2|24|48) hours?|permanent|terminated|disabled/i.test(body);

  // Check for attachment warnings
  const attachmentWarnings: string[] = [];
  if (body.toLowerCase().includes('attachment') || body.toLowerCase().includes('.exe') || body.toLowerCase().includes('.zip')) {
    attachmentWarnings.push('Email mentions executable attachments - potential malware risk');
  }

  return {
    suspiciousKeywords: Object.entries(suspiciousKeywords).map(([keyword, count]) => ({ keyword, count })),
    shortenedUrls,
    malformedLinks,
    impersonationAttempts: [...new Set(impersonationAttempts)],
    urgencyLanguageDetected,
    attachmentWarnings,
  };
}

function calculatePhishingScore(headers: HeaderAnalysis, body: BodyAnalysis): number {
  let score = 0;

  // Header analysis scoring
  if (headers.spfResult === 'fail') score += 15;
  else if (headers.spfResult === 'softfail') score += 8;
  
  if (headers.dkimResult === 'fail') score += 15;
  
  if (headers.suspiciousDomainTLD) score += 25;
  if (headers.domainMismatches.length > 0) score += 20;
  
  if (headers.senderIPReputation === 'suspicious') score += 10;
  if (headers.senderIPReputation === 'malicious') score += 30;

  // Body analysis scoring
  score += Math.min(body.suspiciousKeywords.length * 3, 20);
  score += body.shortenedUrls.length * 10;
  score += body.malformedLinks.length * 12;
  score += body.impersonationAttempts.length * 15;
  if (body.urgencyLanguageDetected) score += 12;
  score += body.attachmentWarnings.length * 8;

  return Math.min(Math.max(score, 0), 100);
}

function generateExplanations(headers: HeaderAnalysis, body: BodyAnalysis, score: number): string[] {
  const explanations: string[] = [];

  if (headers.suspiciousDomainTLD) {
    explanations.push(`Domain uses suspicious TLD (.tk/.ml/.ga/.cf) - high phishing risk indicator`);
  }
  if (headers.spfResult === 'fail') {
    explanations.push('SPF authentication failed - email may be spoofed');
  }
  if (headers.dkimResult === 'fail') {
    explanations.push('DKIM signature verification failed - sender identity cannot be verified');
  }
  if (headers.domainMismatches.length > 0) {
    explanations.push(...headers.domainMismatches.map(m => `Domain mismatch: ${m}`));
  }
  if (body.suspiciousKeywords.length > 0) {
    const keywordsList = body.suspiciousKeywords.slice(0, 3).map(k => k.keyword).join(', ');
    explanations.push(`Suspicious keywords detected: ${keywordsList}`);
  }
  if (body.shortenedUrls.length > 0) {
    explanations.push(`Found ${body.shortenedUrls.length} shortened URL(s) - actual destination may be hidden`);
  }
  if (body.malformedLinks.length > 0) {
    explanations.push(`Link text doesn't match destination URL in ${body.malformedLinks.length} place(s) - likely phishing technique`);
  }
  if (body.impersonationAttempts.length > 0) {
    explanations.push(...body.impersonationAttempts);
  }
  if (body.urgencyLanguageDetected) {
    explanations.push('Urgent/time-sensitive language detected - common tactic to pressure victims into hasty action');
  }
  if (body.attachmentWarnings.length > 0) {
    explanations.push(...body.attachmentWarnings);
  }

  if (explanations.length === 0) {
    explanations.push('Email appears legitimate based on analysis - no major phishing indicators detected');
  }

  return explanations;
}

function collectFlaggedContent(headers: HeaderAnalysis, body: BodyAnalysis): FlaggedContent[] {
  const flagged: FlaggedContent[] = [];

  if (headers.suspiciousDomainTLD) {
    flagged.push({ type: 'domain-mismatch', content: 'Suspicious Domain TLD', severity: 'high' });
  }
  if (headers.spfResult === 'fail') {
    flagged.push({ type: 'domain-mismatch', content: 'SPF Failed', severity: 'high' });
  }
  if (headers.dkimResult === 'fail') {
    flagged.push({ type: 'domain-mismatch', content: 'DKIM Failed', severity: 'high' });
  }
  if (headers.domainMismatches.length > 0) {
    headers.domainMismatches.forEach(mismatch => {
      flagged.push({ type: 'domain-mismatch', content: mismatch, severity: 'high' });
    });
  }

  body.suspiciousKeywords.forEach(kw => {
    flagged.push({ type: 'keyword', content: kw.keyword, severity: 'medium' });
  });

  body.shortenedUrls.forEach(url => {
    flagged.push({ type: 'url', content: url.url, severity: 'high' });
  });

  body.malformedLinks.forEach(link => {
    flagged.push({
      type: 'link-mismatch',
      content: `"${link.anchorText}" → ${link.actualUrl}`,
      severity: 'high',
    });
  });

  body.impersonationAttempts.forEach(attempt => {
    flagged.push({ type: 'impersonation', content: attempt, severity: 'high' });
  });

  return flagged;
}

export function analyzeEmail(emailText: string): EmailAnalysis {
  const headers = analyzeHeaders(emailText);
  const body = analyzeBody(emailText);
  const phishingScore = calculatePhishingScore(headers, body);
  
  let riskLevel: 'safe' | 'suspicious' | 'high-risk';
  if (phishingScore < 30) riskLevel = 'safe';
  else if (phishingScore < 60) riskLevel = 'suspicious';
  else riskLevel = 'high-risk';

  return {
    phishingScore,
    riskLevel,
    headers,
    body,
    explanations: generateExplanations(headers, body, phishingScore),
    flaggedContent: collectFlaggedContent(headers, body),
  };
}
