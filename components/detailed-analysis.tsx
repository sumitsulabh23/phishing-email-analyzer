'use client';

import { EmailAnalysis } from '@/lib/phishing-analyzer';
import { AlertCircle, CheckCircle2, AlertTriangle, Shield, Eye } from 'lucide-react';

interface URLAnalysisProps {
  analysis: EmailAnalysis;
}

export function URLAnalysis({ analysis }: URLAnalysisProps) {
  const { body } = analysis;
  const allUrls = body.shortenedUrls.length + body.malformedLinks.length;

  if (allUrls === 0) {
    return null;
  }

  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h3 className="text-lg font-semibold text-cyan-400 mb-4 flex items-center gap-2">
        <Eye className="w-5 h-5" />
        URL Analysis
      </h3>

      <div className="grid gap-4">
        {body.shortenedUrls.length > 0 && (
          <div className="p-4 bg-orange-500/10 border border-orange-500/30 rounded-lg">
            <h4 className="text-sm font-semibold text-orange-400 mb-2 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4" />
              Shortened URLs Detected
            </h4>
            <p className="text-xs text-orange-300 mb-3">
              Shortened URLs hide the actual destination and are often used in phishing attacks to disguise malicious links.
            </p>
            <div className="space-y-2">
              {body.shortenedUrls.map((url, idx) => (
                <div key={idx} className="p-2 bg-slate-800/50 rounded border border-orange-500/20 text-xs text-orange-200 break-all">
                  {url.url}
                </div>
              ))}
            </div>
          </div>
        )}

        {body.malformedLinks.length > 0 && (
          <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg">
            <h4 className="text-sm font-semibold text-red-400 mb-2 flex items-center gap-2">
              <AlertCircle className="w-4 h-4" />
              Link Deception Detected
            </h4>
            <p className="text-xs text-red-300 mb-3">
              The visible link text doesn't match the actual destination URL - a classic phishing technique.
            </p>
            <div className="space-y-3">
              {body.malformedLinks.map((link, idx) => (
                <div key={idx} className="p-3 bg-slate-800/50 rounded border border-red-500/20">
                  <div className="text-xs">
                    <span className="text-red-400 font-semibold">Visible:</span>
                    <span className="text-red-300 ml-2 break-all">"{link.anchorText}"</span>
                  </div>
                  <div className="text-xs mt-1">
                    <span className="text-red-400 font-semibold">Actual:</span>
                    <span className="text-red-300 ml-2 break-all font-mono">{link.actualUrl}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

interface RiskSummaryProps {
  analysis: EmailAnalysis;
}

export function RiskSummary({ analysis }: RiskSummaryProps) {
  const criticalIssues = analysis.flaggedContent.filter(f => f.severity === 'high').length;
  const mediumIssues = analysis.flaggedContent.filter(f => f.severity === 'medium').length;

  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
      <div className="bg-slate-900/50 border border-red-500/50 rounded-lg p-4">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-xs text-gray-400 uppercase tracking-wider">Critical Issues</p>
            <p className="text-3xl font-bold text-red-400 mt-1">{criticalIssues}</p>
          </div>
          <AlertCircle className="w-10 h-10 text-red-500/30" />
        </div>
      </div>

      <div className="bg-slate-900/50 border border-yellow-500/50 rounded-lg p-4">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-xs text-gray-400 uppercase tracking-wider">Medium Issues</p>
            <p className="text-3xl font-bold text-yellow-400 mt-1">{mediumIssues}</p>
          </div>
          <AlertTriangle className="w-10 h-10 text-yellow-500/30" />
        </div>
      </div>

      <div className="bg-slate-900/50 border border-cyan-500/50 rounded-lg p-4">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-xs text-gray-400 uppercase tracking-wider">Total Flags</p>
            <p className="text-3xl font-bold text-cyan-400 mt-1">{analysis.flaggedContent.length}</p>
          </div>
          <Shield className="w-10 h-10 text-cyan-500/30" />
        </div>
      </div>
    </div>
  );
}

interface DetailedFlagsProps {
  analysis: EmailAnalysis;
}

export function DetailedFlags({ analysis }: DetailedFlagsProps) {
  if (analysis.flaggedContent.length === 0) {
    return null;
  }

  const highSeverity = analysis.flaggedContent.filter(f => f.severity === 'high');
  const mediumSeverity = analysis.flaggedContent.filter(f => f.severity === 'medium');
  const lowSeverity = analysis.flaggedContent.filter(f => f.severity === 'low');

  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h3 className="text-lg font-semibold text-cyan-400 mb-4">Detailed Flags</h3>

      <div className="space-y-4">
        {highSeverity.length > 0 && (
          <div>
            <h4 className="text-sm font-semibold text-red-400 mb-2 flex items-center gap-2">
              <AlertCircle className="w-4 h-4" />
              High Severity
            </h4>
            <div className="space-y-2">
              {highSeverity.map((flag, idx) => (
                <div key={idx} className="p-3 bg-red-500/5 border border-red-500/30 rounded">
                  <p className="text-xs text-red-300">
                    <span className="font-semibold">[{flag.type.toUpperCase()}]</span> {flag.content}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        {mediumSeverity.length > 0 && (
          <div>
            <h4 className="text-sm font-semibold text-yellow-400 mb-2 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4" />
              Medium Severity
            </h4>
            <div className="space-y-2">
              {mediumSeverity.map((flag, idx) => (
                <div key={idx} className="p-3 bg-yellow-500/5 border border-yellow-500/30 rounded">
                  <p className="text-xs text-yellow-300">
                    <span className="font-semibold">[{flag.type.toUpperCase()}]</span> {flag.content}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        {lowSeverity.length > 0 && (
          <div>
            <h4 className="text-sm font-semibold text-cyan-400 mb-2 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4" />
              Low Severity
            </h4>
            <div className="space-y-2">
              {lowSeverity.map((flag, idx) => (
                <div key={idx} className="p-3 bg-cyan-500/5 border border-cyan-500/30 rounded">
                  <p className="text-xs text-cyan-300">
                    <span className="font-semibold">[{flag.type.toUpperCase()}]</span> {flag.content}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

interface ActionRecommendationProps {
  analysis: EmailAnalysis;
}

export function ActionRecommendation({ analysis }: ActionRecommendationProps) {
  const getRecommendation = () => {
    if (analysis.riskLevel === 'high-risk') {
      return {
        title: 'DELETE IMMEDIATELY',
        description: 'This email exhibits strong phishing characteristics and should be deleted without opening attachments or clicking links.',
        actions: [
          'Do not click any links or download attachments',
          'Delete this email permanently',
          'Report to IT Security or your email provider',
          'Alert others in your organization if this targets your company',
        ],
        bgColor: 'bg-red-500/10',
        borderColor: 'border-red-500/30',
        textColor: 'text-red-400',
        accentColor: 'text-red-300',
      };
    }

    if (analysis.riskLevel === 'suspicious') {
      return {
        title: 'VERIFY AUTHENTICITY',
        description: 'This email shows signs of being suspicious. Proceed with caution and verify the sender through official channels before taking action.',
        actions: [
          'Do not click links in the email',
          'Contact the sender using a known, trusted contact method',
          'Check the email headers for anomalies',
          'Be suspicious of urgent requests or unusual language',
        ],
        bgColor: 'bg-yellow-500/10',
        borderColor: 'border-yellow-500/30',
        textColor: 'text-yellow-400',
        accentColor: 'text-yellow-300',
      };
    }

    return {
      title: 'APPEARS SAFE',
      description: 'This email passed basic security checks. However, always exercise caution and be mindful of social engineering attacks.',
      actions: [
        'Email structure appears legitimate',
        'No major phishing indicators detected',
        'Still verify requests for sensitive information',
        'Keep security software up to date',
      ],
      bgColor: 'bg-green-500/10',
      borderColor: 'border-green-500/30',
      textColor: 'text-green-400',
      accentColor: 'text-green-300',
    };
  };

  const rec = getRecommendation();

  return (
    <div className={`border-l-4 p-6 rounded-lg ${rec.bgColor} ${rec.borderColor}`}>
      <h3 className={`text-lg font-bold ${rec.textColor} mb-2`}>{rec.title}</h3>
      <p className="text-gray-300 text-sm mb-4">{rec.description}</p>

      <div className="space-y-2">
        <p className={`text-xs font-semibold ${rec.textColor} uppercase tracking-wider`}>Recommended Actions</p>
        <ul className="space-y-1">
          {rec.actions.map((action, idx) => (
            <li key={idx} className={`text-sm ${rec.accentColor} flex items-start gap-2`}>
              <span className="mt-1">•</span>
              <span>{action}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
