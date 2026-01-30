'use client';

import { AlertCircle, BookOpen, Shield, CheckCircle2, AlertTriangle } from 'lucide-react';
import { useState } from 'react';

export function HelpSection() {
  const [expandedSection, setExpandedSection] = useState<string | null>('what-is-phishing');

  const sections = [
    {
      id: 'what-is-phishing',
      title: 'What is Phishing?',
      icon: AlertCircle,
      content:
        'Phishing is a cyberattack technique where attackers impersonate legitimate organizations to steal sensitive information like passwords, credit card numbers, or personal data. Phishing emails typically use social engineering tactics to manipulate recipients into taking harmful actions.',
    },
    {
      id: 'red-flags',
      title: 'Common Red Flags',
      icon: AlertTriangle,
      content: `• Urgent or threatening language demanding immediate action
• Requests for passwords or sensitive information
• Suspicious or mismatched email addresses
• Links that don't match the displayed text
• Poor grammar, spelling, or formatting
• Unexpected attachments, especially .exe or .zip files
• "Verify account" or "Update payment" requests from companies you know
• Generic greetings instead of your name
• Too-good-to-be-true offers or claims`,
    },
    {
      id: 'header-analysis',
      title: 'Understanding Header Analysis',
      icon: Shield,
      content: `SPF (Sender Policy Framework): Verifies that an email comes from an authorized server for that domain. A failing SPF may indicate spoofing.

DKIM (DomainKeys Identified Mail): Digitally signs emails to confirm they haven't been altered and come from the claimed sender.

DMARC (Domain-based Message Authentication): Combines SPF and DKIM checks to protect email domains from unauthorized use.

Domain Mismatches: When the From, Reply-To, or Return-Path addresses use different domains, it's a strong phishing indicator.`,
    },
    {
      id: 'body-analysis',
      title: 'Understanding Body Analysis',
      icon: BookOpen,
      content: `Suspicious Keywords: Words like "urgent," "verify," "confirm," "suspended," and "immediate action" are commonly used in phishing to pressure quick decisions.

Shortened URLs: Links hidden behind URL shorteners like bit.ly or tinyurl are often used to hide malicious destinations.

Link Mismatches: When the visible link text doesn't match the actual URL destination, it's a classic phishing deception technique.

Brand Impersonation: Phishers often use brand names (PayPal, Google, Microsoft) without legitimate domain connections to create false trust.

Urgency Language: Phishing emails commonly use time-sensitive language to bypass careful analysis and encourage hasty action.`,
    },
    {
      id: 'best-practices',
      title: 'Best Practices for Email Security',
      icon: CheckCircle2,
      content: `• Never click links in suspicious emails - always navigate to websites directly
• Verify sender addresses carefully - look beyond just the display name
• Hover over links to see the actual destination before clicking
• Enable two-factor authentication on important accounts
• Keep software and security tools updated
• Report phishing emails to your IT department or email provider
• Don't download attachments from unknown senders
• Be skeptical of unexpected requests for information
• Use password managers to avoid entering credentials on phishing sites
• Educate yourself about current phishing tactics and trends`,
    },
  ];

  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h2 className="text-2xl font-bold text-cyan-400 mb-6 flex items-center gap-2">
        <BookOpen className="w-6 h-6" />
        Email Security Guide
      </h2>

      <div className="space-y-3">
        {sections.map(section => {
          const Icon = section.icon;
          const isExpanded = expandedSection === section.id;

          return (
            <div key={section.id} className="border border-slate-700/50 rounded-lg overflow-hidden">
              <button
                onClick={() => setExpandedSection(isExpanded ? null : section.id)}
                className="w-full px-4 py-3 bg-slate-800/30 hover:bg-slate-800/50 transition-colors flex items-center justify-between"
              >
                <div className="flex items-center gap-3">
                  <Icon className="w-5 h-5 text-cyan-400 flex-shrink-0" />
                  <span className="font-semibold text-gray-200">{section.title}</span>
                </div>
                <span className={`text-cyan-400 transition-transform ${isExpanded ? 'rotate-180' : ''}`}>
                  ▼
                </span>
              </button>

              {isExpanded && (
                <div className="px-4 py-3 bg-slate-900/20 border-t border-slate-700/50">
                  <p className="text-gray-300 text-sm whitespace-pre-line leading-relaxed">{section.content}</p>
                </div>
              )}
            </div>
          );
        })}
      </div>

      <div className="mt-6 p-4 bg-blue-500/10 border border-blue-500/30 rounded-lg">
        <p className="text-blue-300 text-sm">
          <span className="font-semibold">Pro Tip:</span> When in doubt, contact the organization directly using a known phone number or website address, not information from the email.
        </p>
      </div>
    </div>
  );
}

export function DetectionMethodsInfo() {
  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h3 className="text-lg font-semibold text-cyan-400 mb-4">Detection Methodology</h3>

      <div className="space-y-4">
        <div>
          <h4 className="font-semibold text-gray-200 mb-2 flex items-center gap-2">
            <Shield className="w-4 h-4 text-cyan-400" />
            Email Authentication Checks
          </h4>
          <p className="text-sm text-gray-400">
            Verifies SPF, DKIM, and DMARC authentication records to confirm the email source is legitimate.
          </p>
        </div>

        <div>
          <h4 className="font-semibold text-gray-200 mb-2 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-yellow-400" />
            Domain Analysis
          </h4>
          <p className="text-sm text-gray-400">
            Detects suspicious domains, domain mismatches, and TLDs commonly used in phishing attacks.
          </p>
        </div>

        <div>
          <h4 className="font-semibold text-gray-200 mb-2 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-red-400" />
            Content Analysis
          </h4>
          <p className="text-sm text-gray-400">
            Identifies suspicious keywords, shortened URLs, malformed links, and brand impersonation attempts.
          </p>
        </div>

        <div>
          <h4 className="font-semibold text-gray-200 mb-2 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-green-400" />
            Behavioral Patterns
          </h4>
          <p className="text-sm text-gray-400">
            Detects common phishing tactics including urgency language, unusual sender behavior, and social engineering.
          </p>
        </div>
      </div>

      <div className="mt-4 p-3 bg-yellow-500/10 border border-yellow-500/30 rounded">
        <p className="text-yellow-300 text-xs">
          <span className="font-semibold">Note:</span> This tool provides rule-based analysis and should be used alongside other security measures. Always use your own judgment and consult with IT security professionals for sensitive matters.
        </p>
      </div>
    </div>
  );
}

export function QuickTips() {
  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h3 className="text-lg font-semibold text-cyan-400 mb-4">Quick Tips for SOC Analysts</h3>

      <ul className="space-y-2 text-sm text-gray-300">
        <li className="flex items-start gap-2">
          <span className="text-cyan-400 font-bold">•</span>
          <span>Always check sender email addresses carefully - attackers often use domains that look similar to legitimate ones</span>
        </li>
        <li className="flex items-start gap-2">
          <span className="text-cyan-400 font-bold">•</span>
          <span>Examine all headers and SMTP routing information for signs of spoofing or forwarding from suspicious sources</span>
        </li>
        <li className="flex items-start gap-2">
          <span className="text-cyan-400 font-bold">•</span>
          <span>Be wary of emails requesting immediate action or threatening account suspension or legal consequences</span>
        </li>
        <li className="flex items-start gap-2">
          <span className="text-cyan-400 font-bold">•</span>
          <span>Document and report phishing attempts to improve organizational awareness and defenses</span>
        </li>
        <li className="flex items-start gap-2">
          <span className="text-cyan-400 font-bold">•</span>
          <span>Use threat intelligence feeds to cross-reference suspicious domains and IP addresses</span>
        </li>
        <li className="flex items-start gap-2">
          <span className="text-cyan-400 font-bold">•</span>
          <span>Analyze attachment metadata and file hashes when suspicious files are present</span>
        </li>
      </ul>
    </div>
  );
}
