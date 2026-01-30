import React from "react"
import type { Metadata, Viewport } from 'next'
import { Geist, Geist_Mono } from 'next/font/google'
import { Analytics } from '@vercel/analytics/next'
import './globals.css'

const _geist = Geist({ subsets: ["latin"] });
const _geistMono = Geist_Mono({ subsets: ["latin"] });

export const viewport: Viewport = {
  colorScheme: 'dark',
  themeColor: '#0f172a',
  width: 'device-width',
  initialScale: 1,
  maximumScale: 5,
}

export const metadata: Metadata = {
  title: 'Phishing Email Analyzer - SOC Tool | 📧 Email Security Dashboard',
  description: 'Advanced AI-powered email security analysis tool for detecting phishing attempts, suspicious emails, and email-based attacks. Professional SOC-level cybersecurity dashboard for email threat analysis and security training.',
  keywords: 'phishing detector, email security, phishing analysis, cybersecurity, email threat detection, SOC tool, email analyzer',
  generator: 'v0.app',
  creator: 'v0',
  publisher: 'v0',
  robots: 'index, follow',
  icons: {
    icon: [
      {
        url: '/icon-light-32x32.png',
        media: '(prefers-color-scheme: light)',
      },
      {
        url: '/icon-dark-32x32.png',
        media: '(prefers-color-scheme: dark)',
      },
      {
        url: '/icon.svg',
        type: 'image/svg+xml',
      },
    ],
    apple: '/apple-icon.png',
  },
  openGraph: {
    type: 'website',
    locale: 'en_US',
    url: 'https://phishing-analyzer.vercel.app',
    title: 'Phishing Email Analyzer - Professional Email Security Tool',
    description: 'Advanced phishing detection and email security analysis dashboard',
    siteName: 'Phishing Email Analyzer',
  },
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode
}>) {
  return (
    <html lang="en">
      <body className={`font-sans antialiased`}>
        {children}
        <Analytics />
      </body>
    </html>
  )
}