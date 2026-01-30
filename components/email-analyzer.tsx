'use client';

import React from "react"

import { useState } from 'react';
import { EmailAnalysis } from '@/lib/phishing-analyzer';
import { PhishingScoreGauge, HeaderAnalysisCard, BodyAnalysisCard, ExplanationPanel } from './analysis-panels';
import { URLAnalysis, RiskSummary, DetailedFlags, ActionRecommendation } from './detailed-analysis';
import { ExportOptions, ScoreBreakdown } from './export-and-report';
import { HelpSection, DetectionMethodsInfo, QuickTips } from './help-and-info';
import { Upload, Send, Loader, Zap, HelpCircle } from 'lucide-react';
import { getSampleEmail } from '@/lib/sample-emails';

export function EmailAnalyzerDashboard() {
  const [emailText, setEmailText] = useState('');
  const [analysis, setAnalysis] = useState<EmailAnalysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState<'analyzer' | 'help'>('analyzer');

  const handleAnalyze = async () => {
    if (!emailText.trim()) {
      setError('Please paste an email to analyze');
      return;
    }

    setError('');
    setLoading(true);

    try {
      const response = await fetch('/api/analyze-email', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ emailText }),
      });

      if (!response.ok) {
        throw new Error('Failed to analyze email');
      }

      const data = await response.json();
      setAnalysis(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'An error occurred');
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      const content = event.target?.result as string;
      setEmailText(content);
      setError('');
    };
    reader.readAsText(file);
  };

  const handleClear = () => {
    setEmailText('');
    setAnalysis(null);
    setError('');
  };

  const loadSampleEmail = (type: 'phishing' | 'suspicious' | 'safe' | 'highRisk') => {
    const sample = getSampleEmail(type);
    setEmailText(sample);
    setError('');
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-blue-950 to-slate-950 relative">
      {/* Animated background elements */}
      <div className="fixed inset-0 overflow-hidden pointer-events-none z-0">
        <div className="absolute top-0 right-0 w-96 h-96 bg-cyan-500/8 rounded-full blur-3xl animate-pulse" style={{ animation: 'glowPulse 4s ease-in-out infinite' }}></div>
        <div className="absolute bottom-0 left-0 w-96 h-96 bg-blue-500/8 rounded-full blur-3xl animate-pulse" style={{ animation: 'glowPulse 6s ease-in-out infinite 1s' }}></div>
        <div className="absolute top-1/2 right-1/4 w-72 h-72 bg-indigo-500/5 rounded-full blur-3xl"></div>
      </div>

      <div className="relative z-10">
        {/* Header */}
        <header className="border-b border-slate-600/20 bg-slate-950/40 backdrop-blur-md">
          <div className="max-w-7xl mx-auto px-4 py-8">
            {/* Logo and Title */}
            <div className="flex items-center gap-4 mb-2">
              <div className="text-5xl drop-shadow-lg">📧</div>
              <div>
                <h1 className="text-4xl font-bold bg-gradient-to-r from-cyan-300 via-blue-400 to-cyan-300 bg-clip-text text-transparent">
                  Phishing Email Analyzer
                </h1>
                <p className="text-slate-400 text-sm mt-1">Advanced SOC-Level Email Security Analysis</p>
              </div>
            </div>
          </div>

          {/* Tabs */}
          <div className="border-t border-slate-600/20 bg-slate-900/30">
            <div className="max-w-7xl mx-auto px-4 flex gap-6">
              <button
                onClick={() => setActiveTab('analyzer')}
                className={`py-4 px-4 font-semibold text-sm transition-all duration-300 border-b-2 ${
                  activeTab === 'analyzer'
                    ? 'text-cyan-300 border-cyan-400 bg-slate-800/30'
                    : 'text-slate-400 border-transparent hover:text-slate-300 hover:bg-slate-800/20'
                }`}
              >
                Analyzer
              </button>
              <button
                onClick={() => setActiveTab('help')}
                className={`py-4 px-4 font-semibold text-sm transition-all duration-300 border-b-2 flex items-center gap-2 ${
                  activeTab === 'help'
                    ? 'text-cyan-300 border-cyan-400 bg-slate-800/30'
                    : 'text-slate-400 border-transparent hover:text-slate-300 hover:bg-slate-800/20'
                }`}
              >
                <HelpCircle className="w-4 h-4" />
                Security Guide
              </button>
            </div>
          </div>
        </header>

        <main className="max-w-7xl mx-auto px-4 py-8">
          {activeTab === 'analyzer' ? (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
              {/* Input Panel */}
              <div className="lg:col-span-1">
                <div className="bg-slate-900/50 border border-slate-700/50 rounded-lg p-6 sticky top-8">
                  <h2 className="text-lg font-semibold text-cyan-400 mb-4">Email Input</h2>

                  {/* Textarea */}
                  <div className="space-y-4">
                    <div>
                      <label className="block text-sm font-semibold text-slate-200 mb-2">Raw Email (Headers + Body)</label>
                      <textarea
                        value={emailText}
                        onChange={(e) => {
                          setEmailText(e.target.value);
                          setError('');
                        }}
                        placeholder="Paste raw email headers and body content here..."
                        className="w-full h-40 bg-slate-800/60 border border-slate-600/50 rounded-lg p-4 text-slate-100 placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/60 focus:border-cyan-500/50 font-mono text-xs resize-none transition-all"
                      />
                    </div>

                    {/* File Upload */}
                    <div className="relative">
                      <input
                        type="file"
                        accept=".eml,.txt"
                        onChange={handleFileUpload}
                        className="hidden"
                        id="file-upload"
                      />
                      <label
                        htmlFor="file-upload"
                        className="block w-full border-2 border-dashed border-slate-600/40 rounded-lg p-6 text-center cursor-pointer hover:border-cyan-400/60 hover:bg-slate-800/50 transition-all duration-300 group"
                      >
                        <Upload className="w-5 h-5 text-slate-400 group-hover:text-cyan-400 mx-auto mb-2 transition-colors" />
                        <p className="text-xs text-slate-400 group-hover:text-slate-300">Upload .eml or .txt file</p>
                      </label>
                    </div>

                    {/* Error Message */}
                    {error && (
                      <div className="p-3 bg-red-500/10 border border-red-500/40 rounded-lg text-red-300 text-sm backdrop-blur-sm">
                        {error}
                      </div>
                    )}

                    {/* Action Buttons */}
                    <div className="flex gap-2">
                      <button
                        onClick={handleAnalyze}
                        disabled={loading || !emailText.trim()}
                        className="flex-1 bg-gradient-to-r from-cyan-500 to-blue-500 hover:from-cyan-400 hover:to-blue-400 disabled:from-slate-700 disabled:to-slate-700 text-white font-semibold py-3 px-4 rounded-lg transition-all flex items-center justify-center gap-2 shadow-lg hover:shadow-cyan-500/40 disabled:shadow-none disabled:opacity-50"
                      >
                        {loading ? (
                          <>
                            <Loader className="w-4 h-4 animate-spin" />
                            Analyzing...
                          </>
                        ) : (
                          <>
                            <Send className="w-4 h-4" />
                            Analyze
                          </>
                        )}
                      </button>
                      {analysis && (
                        <button
                          onClick={handleClear}
                          className="px-4 py-3 border border-slate-600/50 hover:border-slate-500 text-slate-400 hover:text-slate-200 rounded-lg transition-all hover:bg-slate-800/30"
                        >
                          Clear
                        </button>
                      )}
                    </div>

                    {/* Sample Emails */}
                    <div className="rounded-lg border border-slate-600/30 bg-slate-800/20 p-4">
                      <p className="text-xs font-semibold text-slate-300 mb-3 flex items-center gap-2">
                        <Zap className="w-3 h-3 text-cyan-400" /> Try a Sample Email
                      </p>
                      <div className="grid grid-cols-2 gap-2">
                        <button
                          onClick={() => loadSampleEmail('safe')}
                          className="text-xs py-2 px-3 rounded-md bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25 hover:border-emerald-500/60 transition-all"
                        >
                          ✓ Safe Email
                        </button>
                        <button
                          onClick={() => loadSampleEmail('suspicious')}
                          className="text-xs py-2 px-3 rounded-md bg-amber-500/15 border border-amber-500/40 text-amber-300 hover:bg-amber-500/25 hover:border-amber-500/60 transition-all"
                        >
                          ⚠ Suspicious
                        </button>
                        <button
                          onClick={() => loadSampleEmail('phishing')}
                          className="text-xs py-2 px-3 rounded-md bg-orange-500/15 border border-orange-500/40 text-orange-300 hover:bg-orange-500/25 hover:border-orange-500/60 transition-all"
                        >
                          🎣 Phishing
                        </button>
                        <button
                          onClick={() => loadSampleEmail('highRisk')}
                          className="text-xs py-2 px-3 rounded-md bg-red-500/15 border border-red-500/40 text-red-300 hover:bg-red-500/25 hover:border-red-500/60 transition-all"
                        >
                          ⛔ High Risk
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              {/* Results Panel */}
              {analysis && (
                <div className="lg:col-span-2 space-y-4">
                  {/* Risk Score */}
                  <div className="bg-slate-800/40 border border-slate-600/30 rounded-lg p-6 flex justify-center backdrop-blur-sm">
                    <PhishingScoreGauge score={analysis.phishingScore} riskLevel={analysis.riskLevel} />
                  </div>

                  {/* Risk Summary Cards */}
                  <RiskSummary analysis={analysis} />

                  {/* Action Recommendation */}
                  <ActionRecommendation analysis={analysis} />

                  {/* Header Analysis */}
                  <HeaderAnalysisCard analysis={analysis} />

                  {/* Body Analysis */}
                  <BodyAnalysisCard analysis={analysis} />

                  {/* URL Analysis */}
                  <URLAnalysis analysis={analysis} />

                  {/* Detailed Flags */}
                  <DetailedFlags analysis={analysis} />

                  {/* Explanation Panel */}
                  <ExplanationPanel analysis={analysis} />

                  {/* Score Breakdown */}
                  <ScoreBreakdown analysis={analysis} />

                  {/* Export Options */}
                  <ExportOptions analysis={analysis} />
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-6">
              <HelpSection />
              <DetectionMethodsInfo />
              <QuickTips />
            </div>
          )}
        </main>

        {/* Footer */}
        <footer className="border-t border-slate-700/50 bg-slate-900/30 backdrop-blur-sm mt-12">
          <div className="max-w-7xl mx-auto px-4 py-6 text-center text-gray-500 text-xs">
            <p>
              Phishing Email Analyzer v1.0 • For SOC analysts and cybersecurity professionals
            </p>
          </div>
        </footer>
      </div>
    </div>
  );
}
