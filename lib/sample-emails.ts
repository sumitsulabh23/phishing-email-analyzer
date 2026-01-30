// Sample emails for testing the phishing analyzer

export const SAMPLE_EMAILS = {
  phishing: `From: "PayPal Security" <security@paypal-verify.tk>
Return-Path: <no-reply@secure-verify.io>
Reply-To: verify@confirm-paypal.net
Subject: URGENT: Verify Your PayPal Account Now
Date: Thu, 30 Jan 2026 10:15:00 +0000

Hello PayPal User,

We have detected unusual activity on your account. Your account has been suspended pending verification.

CLICK HERE NOW to verify your account and restore access immediately!

This is a time-sensitive matter. If you do not verify within 24 hours, your account will be permanently locked.

Please click the link below:
[Verify Your Account](http://paypal-security-verify.tk/confirm?user=123456)

Thank you,
PayPal Security Team
paypal-verify.tk`,

  suspicious: `From: Bank of America <alerts@bankofamerica.com>
Return-Path: <support@bankofamerica.com>
Reply-To: alerts@bankofamerica.net
Subject: Update Required: Confirm Your Identity
Date: Wed, 29 Jan 2026 14:30:00 +0000

Dear Customer,

We need to verify some information on your account due to recent suspicious activity.

Please update your information here: bit.ly/verify-bank

For security reasons, you must complete this verification within 48 hours.

We appreciate your prompt attention to this urgent matter.

Best regards,
Bank of America Security`,

  safe: `From: "Jane Smith" <jane.smith@company.com>
Return-Path: <jane.smith@company.com>
Reply-To: jane.smith@company.com
Subject: Project Update - Q1 2026
Date: Thu, 30 Jan 2026 09:00:00 +0000

Hi Team,

I wanted to share an update on the Q1 2026 project deliverables.

We've made great progress on the backend infrastructure. The team will present findings at the Tuesday standup.

Key milestones:
- API endpoints: 85% complete
- Database optimization: In progress
- Testing phase: Scheduled for next week

Let me know if you have any questions.

Best regards,
Jane Smith
Project Manager
company.com`,

  highRisk: `From: "Microsoft Support" <support@microsof7.com>
Return-Path: <noreply@verify-ms.ru>
Reply-To: admin@fake-microsoft.net
Subject: ACTION REQUIRED: Your Microsoft Account Has Been Compromised!
Date: Thu, 30 Jan 2026 11:45:00 +0000

YOUR ACCOUNT HAS BEEN COMPROMISED!

An unauthorized user has attempted to access your Microsoft account from a foreign IP address.

IMMEDIATE ACTION REQUIRED:

Click here immediately: [Click Now](http://microsof7.com/verify/user=12345&token=xyz)

Failure to act within 1 hour will result in permanent account termination and data loss.

Your account recovery code: URGENT_VERIFY_NOW_12345

Do NOT ignore this email.

- Microsoft Security Team
microsof7.com`,
};

export function getSampleEmail(type: 'phishing' | 'suspicious' | 'safe' | 'highRisk'): string {
  return SAMPLE_EMAILS[type];
}
