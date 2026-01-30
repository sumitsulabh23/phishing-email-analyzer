'use client';

import { EmailAnalysis } from '@/lib/phishing-analyzer';
import { AlertCircle, CheckCircle2, AlertTriangle } from 'lucide-react';

interface PhishingScoreGaugeProps {
  score: number;
  riskLevel: 'safe' | 'suspicious' | 'high-risk';
}

export function PhishingScoreGauge({ score, riskLevel }: PhishingScoreGaugeProps) {
  const getColor = () => {
    if (riskLevel === 'safe') return '#00ff88';
    if (riskLevel === 'suspicious') return '#ffa500';
    return '#ff0055';
  };

  const getBackgroundColor = () => {
    if (riskLevel === 'safe') return 'bg-green-500/20';
    if (riskLevel === 'suspicious') return 'bg-yellow-500/20';
    return 'bg-red-500/20';
  };

  const getBorderColor = () => {
    if (riskLevel === 'safe') return 'border-green-500/50';
    if (riskLevel === 'suspicious') return 'border-yellow-500/50';
    return 'border-red-500/50';
  };

  const angle = (score / 100) * 180 - 90;

  return (
    <div className="flex flex-col items-center gap-4">
      <div className="relative w-48 h-24">
        <svg
          viewBox="0 0 200 100"
          className="w-full h-full"
          style={{ filter: 'drop-shadow(0 0 20px rgba(0, 255, 136, 0.1))' }}
        >
          {/* Background arc */}
          <path
            d="M 20 80 A 60 60 0 0 1 180 80"
            fill="none"
            stroke="rgba(255, 255, 255, 0.1)"
            strokeWidth="8"
            strokeLinecap="round"
          />

          {/* Risk zones */}
          <path
            d="M 20 80 A 60 60 0 0 1 92 20"
            fill="none"
            stroke="rgba(0, 255, 136, 0.3)"
            strokeWidth="8"
            strokeLinecap="round"
          />
          <path
            d="M 92 20 A 60 60 0 0 1 156 48"
            fill="none"
            stroke="rgba(255, 165, 0, 0.3)"
            strokeWidth="8"
            strokeLinecap="round"
          />
          <path
            d="M 156 48 A 60 60 0 0 1 180 80"
            fill="none"
            stroke="rgba(255, 0, 85, 0.3)"
            strokeWidth="8"
            strokeLinecap="round"
          />

          {/* Needle */}
          <line
            x1="100"
            y1="80"
            x2={100 + 50 * Math.cos((angle * Math.PI) / 180)}
            y2={80 + 50 * Math.sin((angle * Math.PI) / 180)}
            stroke={getColor()}
            strokeWidth="3"
            strokeLinecap="round"
            style={{
              filter: `drop-shadow(0 0 10px ${getColor()})`,
              transition: 'all 0.3s ease-out',
            }}
          />

          {/* Center dot */}
          <circle
            cx="100"
            cy="80"
            r="5"
            fill={getColor()}
            style={{ filter: `drop-shadow(0 0 8px ${getColor()})` }}
          />

          {/* Labels */}
          <text x="30" y="100" fill="rgba(255, 255, 255, 0.6)" fontSize="12" textAnchor="middle">
            Safe
          </text>
          <text x="100" y="100" fill="rgba(255, 255, 255, 0.6)" fontSize="12" textAnchor="middle">
            Suspicious
          </text>
          <text x="170" y="100" fill="rgba(255, 255, 255, 0.6)" fontSize="12" textAnchor="middle">
            High Risk
          </text>
        </svg>
      </div>

      <div className={`text-center p-4 rounded-lg border ${getBackgroundColor()} ${getBorderColor()}`}>
        <div className="text-4xl font-bold" style={{ color: getColor() }}>
          {score}
        </div>
        <div className="text-sm text-gray-400 mt-1">Phishing Risk Score</div>
        <div className="text-xs text-gray-500 mt-2 uppercase tracking-wider">
          {riskLevel === 'safe' && '✓ Safe'}
          {riskLevel === 'suspicious' && '⚠ Suspicious'}
          {riskLevel === 'high-risk' && '🚨 High Risk'}
        </div>
      </div>
    </div>
  );
}

interface HeaderAnalysisCardProps {
  analysis: EmailAnalysis;
}

export function HeaderAnalysisCard({ analysis }: HeaderAnalysisCardProps) {
  const { headers } = analysis;

  const getStatusIcon = (status: string) => {
    if (status === 'pass') return <CheckCircle2 className="w-5 h-5 text-green-500" />;
    if (status === 'fail') return <AlertCircle className="w-5 h-5 text-red-500" />;
    if (status === 'neutral') return <AlertTriangle className="w-5 h-5 text-yellow-500" />;
    return <AlertCircle className="w-5 h-5 text-gray-500" />;
  };

  const getStatusText = (status: string) => {
    if (status === 'pass') return 'text-green-400';
    if (status === 'fail') return 'text-red-400';
    if (status === 'neutral') return 'text-yellow-400';
    return 'text-gray-400';
  };

  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h3 className="text-lg font-semibold text-cyan-400 mb-4">Header Analysis</h3>

      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <span className="text-gray-300">SPF Result</span>
          <div className="flex items-center gap-2">
            {getStatusIcon(headers.spfResult)}
            <span className={`font-mono text-sm ${getStatusText(headers.spfResult)}`}>
              {headers.spfResult.toUpperCase()}
            </span>
          </div>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-gray-300">DKIM Result</span>
          <div className="flex items-center gap-2">
            {getStatusIcon(headers.dkimResult)}
            <span className={`font-mono text-sm ${getStatusText(headers.dkimResult)}`}>
              {headers.dkimResult.toUpperCase()}
            </span>
          </div>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-gray-300">DMARC Policy</span>
          <span className="font-mono text-sm text-gray-400">{headers.dmarcPolicy}</span>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-gray-300">Sender IP</span>
          <span className="font-mono text-sm text-gray-400">{headers.senderIP}</span>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-gray-300">IP Reputation</span>
          <span
            className={`font-mono text-sm ${
              headers.senderIPReputation === 'clean'
                ? 'text-green-400'
                : headers.senderIPReputation === 'suspicious'
                  ? 'text-yellow-400'
                  : 'text-red-400'
            }`}
          >
            {headers.senderIPReputation.toUpperCase()}
          </span>
        </div>

        {headers.domainMismatches.length > 0 && (
          <div className="mt-4 pt-4 border-t border-slate-700/50">
            <p className="text-yellow-400 text-sm font-semibold mb-2">Domain Mismatches Detected:</p>
            <ul className="space-y-1">
              {headers.domainMismatches.map((mismatch, idx) => (
                <li key={idx} className="text-red-400 text-sm flex items-start gap-2">
                  <span className="mt-1">•</span>
                  <span>{mismatch}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}

interface BodyAnalysisCardProps {
  analysis: EmailAnalysis;
}

export function BodyAnalysisCard({ analysis }: BodyAnalysisCardProps) {
  const { body } = analysis;

  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h3 className="text-lg font-semibold text-cyan-400 mb-4">Body Analysis</h3>

      <div className="space-y-4">
        {body.suspiciousKeywords.length > 0 && (
          <div>
            <h4 className="text-sm font-semibold text-yellow-400 mb-2">
              Suspicious Keywords ({body.suspiciousKeywords.length})
            </h4>
            <div className="flex flex-wrap gap-2">
              {body.suspiciousKeywords.map((kw, idx) => (
                <span
                  key={idx}
                  className="px-2 py-1 bg-yellow-500/20 border border-yellow-500/50 rounded text-xs text-yellow-300"
                >
                  "{kw.keyword}" ({kw.count}x)
                </span>
              ))}
            </div>
          </div>
        )}

        {body.shortenedUrls.length > 0 && (
          <div>
            <h4 className="text-sm font-semibold text-orange-400 mb-2">
              Shortened URLs ({body.shortenedUrls.length})
            </h4>
            <div className="space-y-1">
              {body.shortenedUrls.map((url, idx) => (
                <div key={idx} className="p-2 bg-orange-500/10 border border-orange-500/30 rounded text-xs text-orange-300 break-all">
                  {url.url}
                </div>
              ))}
            </div>
          </div>
        )}

        {body.malformedLinks.length > 0 && (
          <div>
            <h4 className="text-sm font-semibold text-red-400 mb-2">
              Link Mismatches ({body.malformedLinks.length})
            </h4>
            <div className="space-y-2">
              {body.malformedLinks.map((link, idx) => (
                <div key={idx} className="p-2 bg-red-500/10 border border-red-500/30 rounded text-xs text-red-300">
                  <div className="font-semibold">Text: "{link.anchorText}"</div>
                  <div className="text-red-400 break-all">URL: {link.actualUrl}</div>
                </div>
              ))}
            </div>
          </div>
        )}

        {body.impersonationAttempts.length > 0 && (
          <div>
            <h4 className="text-sm font-semibold text-red-400 mb-2">
              Brand Impersonation Attempts ({body.impersonationAttempts.length})
            </h4>
            <ul className="space-y-1">
              {body.impersonationAttempts.map((attempt, idx) => (
                <li key={idx} className="text-red-300 text-sm flex items-start gap-2">
                  <span className="mt-1">•</span>
                  <span>{attempt}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {body.urgencyLanguageDetected && (
          <div className="p-3 bg-yellow-500/10 border border-yellow-500/30 rounded">
            <p className="text-yellow-300 text-sm flex items-start gap-2">
              <span>⚡</span>
              <span>Urgent or time-sensitive language detected - common phishing tactic</span>
            </p>
          </div>
        )}

        {body.suspiciousKeywords.length === 0 &&
          body.shortenedUrls.length === 0 &&
          body.malformedLinks.length === 0 &&
          body.impersonationAttempts.length === 0 &&
          !body.urgencyLanguageDetected && (
            <p className="text-gray-400 text-sm italic">No suspicious body content detected</p>
          )}
      </div>
    </div>
  );
}

interface ExplanationPanelProps {
  analysis: EmailAnalysis;
}

export function ExplanationPanel({ analysis }: ExplanationPanelProps) {
  return (
    <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6">
      <h3 className="text-lg font-semibold text-cyan-400 mb-4">Analysis Report</h3>

      <div className="space-y-2">
        {analysis.explanations.map((explanation, idx) => (
          <div key={idx} className="flex items-start gap-3 p-2">
            <span className="text-cyan-400 font-bold mt-0.5">•</span>
            <p className="text-gray-300 text-sm">{explanation}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
