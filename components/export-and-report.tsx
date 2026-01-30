'use client';

import { EmailAnalysis } from '@/lib/phishing-analyzer';
import { Download, Share2, Copy, Check } from 'lucide-react';
import { useState } from 'react';

interface ExportOptionsProps {
  analysis: EmailAnalysis;
}

export function ExportOptions({ analysis }: ExportOptionsProps) {
  const [copied, setCopied] = useState(false);

  const generateJSON = () => {
    return JSON.stringify(analysis, null, 2);
  };

  const generateMarkdown = () => {
    let markdown = `# Phishing Email Analysis Report\n\n`;
    markdown += `**Analysis Date:** ${new Date().toLocaleString()}\n\n`;
    markdown += `## Risk Level: ${analysis.riskLevel.toUpperCase()}\n`;
    markdown += `**Phishing Score:** ${analysis.phishingScore}/100\n\n`;

    markdown += `## Headers Analysis\n`;
    markdown += `- **SPF:** ${analysis.headers.spfResult}\n`;
    markdown += `- **DKIM:** ${analysis.headers.dkimResult}\n`;
    markdown += `- **DMARC:** ${analysis.headers.dmarcPolicy}\n`;
    markdown += `- **Sender IP Reputation:** ${analysis.headers.senderIPReputation}\n`;
    if (analysis.headers.domainMismatches.length > 0) {
      markdown += `- **Domain Mismatches:** ${analysis.headers.domainMismatches.join(', ')}\n`;
    }
    markdown += '\n';

    markdown += `## Body Analysis\n`;
    if (analysis.body.suspiciousKeywords.length > 0) {
      markdown += `- **Suspicious Keywords:** ${analysis.body.suspiciousKeywords.map(k => `"${k.keyword}"`).join(', ')}\n`;
    }
    if (analysis.body.shortenedUrls.length > 0) {
      markdown += `- **Shortened URLs:** ${analysis.body.shortenedUrls.length} detected\n`;
    }
    if (analysis.body.malformedLinks.length > 0) {
      markdown += `- **Link Mismatches:** ${analysis.body.malformedLinks.length} detected\n`;
    }
    if (analysis.body.impersonationAttempts.length > 0) {
      markdown += `- **Brand Impersonation:** ${analysis.body.impersonationAttempts.join(', ')}\n`;
    }
    markdown += '\n';

    markdown += `## Findings\n`;
    analysis.explanations.forEach(exp => {
      markdown += `- ${exp}\n`;
    });

    return markdown;
  };

  const downloadJSON = () => {
    const data = generateJSON();
    const element = document.createElement('a');
    element.setAttribute('href', `data:text/plain;charset=utf-8,${encodeURIComponent(data)}`);
    element.setAttribute('download', `email-analysis-${Date.now()}.json`);
    element.style.display = 'none';
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
  };

  const downloadMarkdown = () => {
    const data = generateMarkdown();
    const element = document.createElement('a');
    element.setAttribute('href', `data:text/markdown;charset=utf-8,${encodeURIComponent(data)}`);
    element.setAttribute('download', `email-analysis-${Date.now()}.md`);
    element.style.display = 'none';
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
  };

  const copyJSON = () => {
    navigator.clipboard.writeText(generateJSON());
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h3 className="text-lg font-semibold text-cyan-400 mb-4 flex items-center gap-2">
        <Share2 className="w-5 h-5" />
        Export Report
      </h3>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <button
          onClick={downloadJSON}
          className="flex items-center justify-center gap-2 px-4 py-2 bg-slate-800/50 border border-slate-600/50 hover:border-cyan-400/50 hover:bg-slate-800/70 rounded-lg text-gray-300 hover:text-cyan-400 transition-colors text-sm"
        >
          <Download className="w-4 h-4" />
          Download JSON
        </button>

        <button
          onClick={downloadMarkdown}
          className="flex items-center justify-center gap-2 px-4 py-2 bg-slate-800/50 border border-slate-600/50 hover:border-cyan-400/50 hover:bg-slate-800/70 rounded-lg text-gray-300 hover:text-cyan-400 transition-colors text-sm"
        >
          <Download className="w-4 h-4" />
          Download Report
        </button>

        <button
          onClick={copyJSON}
          className="flex items-center justify-center gap-2 px-4 py-2 bg-slate-800/50 border border-slate-600/50 hover:border-cyan-400/50 hover:bg-slate-800/70 rounded-lg text-gray-300 hover:text-cyan-400 transition-colors text-sm"
        >
          {copied ? (
            <>
              <Check className="w-4 h-4 text-green-400" />
              Copied!
            </>
          ) : (
            <>
              <Copy className="w-4 h-4" />
              Copy JSON
            </>
          )}
        </button>
      </div>
    </div>
  );
}

interface ScoreBreakdownProps {
  analysis: EmailAnalysis;
}

export function ScoreBreakdown({ analysis }: ScoreBreakdownProps) {
  const calculateBreakdown = () => {
    let headerPoints = 0;
    let bodyPoints = 0;

    // Header breakdown
    if (analysis.headers.suspiciousDomainTLD) headerPoints += 25;
    if (analysis.headers.spfResult === 'fail') headerPoints += 15;
    if (analysis.headers.dkimResult === 'fail') headerPoints += 15;
    if (analysis.headers.domainMismatches.length > 0) headerPoints += 20;
    if (analysis.headers.senderIPReputation === 'suspicious') headerPoints += 10;
    if (analysis.headers.senderIPReputation === 'malicious') headerPoints += 30;

    // Body breakdown
    bodyPoints += Math.min(analysis.body.suspiciousKeywords.length * 3, 20);
    bodyPoints += analysis.body.shortenedUrls.length * 10;
    bodyPoints += analysis.body.malformedLinks.length * 12;
    bodyPoints += analysis.body.impersonationAttempts.length * 15;
    if (analysis.body.urgencyLanguageDetected) bodyPoints += 12;
    bodyPoints += analysis.body.attachmentWarnings.length * 8;

    return { headerPoints: Math.min(headerPoints, 50), bodyPoints: Math.min(bodyPoints, 50) };
  };

  const { headerPoints, bodyPoints } = calculateBreakdown();

  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h3 className="text-lg font-semibold text-cyan-400 mb-4">Score Breakdown</h3>

      <div className="space-y-4">
        <div>
          <div className="flex justify-between items-center mb-2">
            <span className="text-sm text-gray-300">Header Analysis</span>
            <span className="text-sm font-semibold text-cyan-400">{headerPoints} pts</span>
          </div>
          <div className="w-full bg-slate-800/50 rounded-full h-2 overflow-hidden">
            <div
              className="bg-gradient-to-r from-cyan-500 to-blue-500 h-full rounded-full transition-all"
              style={{ width: `${Math.min((headerPoints / 50) * 100, 100)}%` }}
            ></div>
          </div>
        </div>

        <div>
          <div className="flex justify-between items-center mb-2">
            <span className="text-sm text-gray-300">Body Analysis</span>
            <span className="text-sm font-semibold text-orange-400">{bodyPoints} pts</span>
          </div>
          <div className="w-full bg-slate-800/50 rounded-full h-2 overflow-hidden">
            <div
              className="bg-gradient-to-r from-orange-500 to-red-500 h-full rounded-full transition-all"
              style={{ width: `${Math.min((bodyPoints / 50) * 100, 100)}%` }}
            ></div>
          </div>
        </div>

        <div className="pt-4 border-t border-slate-700/50">
          <div className="flex justify-between items-center">
            <span className="text-sm font-semibold text-gray-300">Total Score</span>
            <span className="text-2xl font-bold text-cyan-400">{analysis.phishingScore}/100</span>
          </div>
        </div>
      </div>
    </div>
  );
}
