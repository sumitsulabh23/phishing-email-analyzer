import { analyzeEmail } from '@/lib/phishing-analyzer';
import { NextRequest, NextResponse } from 'next/server';

export async function POST(request: NextRequest) {
  try {
    const { emailText } = await request.json();

    if (!emailText || typeof emailText !== 'string') {
      return NextResponse.json(
        { error: 'Invalid email text provided' },
        { status: 400 }
      );
    }

    const analysis = analyzeEmail(emailText);

    return NextResponse.json(analysis, { status: 200 });
  } catch (error) {
    console.error('Error analyzing email:', error);
    return NextResponse.json(
      { error: 'Failed to analyze email' },
      { status: 500 }
    );
  }
}
