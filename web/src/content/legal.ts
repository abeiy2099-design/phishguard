// Adapted from the JENA master legal set (lawyer review pending) for what PhishGuard
// really does: no payments, no marketing, no analytics, essential cookies only. Edit the master first when rules change.
import { OPERATOR as O } from "@/lib/operator";

const UPDATED = "November 29, 2026";
const CONTACT = `${O.name}\n${O.postal}\n[${O.email}](mailto:${O.email}) · ${O.phone}`;

export const privacy = `
# Privacy Policy

**Last updated: ${UPDATED}**

This policy explains what personal data ${O.name} ("${O.shortName}," "we," "us") collects through PhishGuard, the phishing email analysis service on this website, why we collect it, who we share it with, and the choices you have. We're based in ${O.postal}. If you have a question, email us at [${O.email}](mailto:${O.email}).

## What we collect

**Information you give us.**
- Account details: your email address and password. We store the password only as a secure hash, never in plain text. If you turn on two-factor sign-in, its secret is stored encrypted.
- Messages you send us, such as support emails.

**Emails you submit for analysis.**
- The full raw source of every email you paste, upload or import: headers, body, links and attachments. These emails usually contain personal data about the people who sent and received them, so only submit emails you're allowed to share.
- The results of each analysis: the checks that fired, the score and the verdict.

**The free check on the home page.**
- You can check one email at a time without an account. We analyze it in memory and send the result back to your browser. We don't save the email or the result.
- To limit each visitor to five free checks a day, we keep a counter tied to your IP address for 24 hours.
- The sender check takes only an email address or domain. We look up the domain's public DNS records, its registration date and the Spamhaus domain blocklist. The part before the @ is never sent anywhere, we never email the address, and we don't save it. A separate 24-hour counter tied to your IP address limits it to twenty checks a day.

**If you connect Gmail.**
- Your Gmail address and a read-only access token from Google, stored encrypted.
- PhishGuard reads the subject, sender and date of recent messages to show you a list, and reads a full message only when you choose it for analysis.

**Information collected automatically.**
- Your IP address, held for up to an hour to limit repeated sign-in attempts, and for 24 hours to count free checks.
- Basic technical data in server logs (IP address, browser type, pages visited and the time of each visit), used to keep the service secure and working.
- Cookies. See our [Cookie Policy](/legal/cookies).

We don't knowingly collect sensitive data such as health information or Social Security numbers. Emails you submit can contain anything, so please don't submit an email that holds sensitive data unless you need it checked.

## How we use it

We use personal data to:
- create and run your account and analyze the emails you submit;
- keep the service secure and prevent abuse;
- answer your questions and send important notices about your account or changes to these policies;
- meet legal duties and respond to valid legal requests.

We don't send marketing email or text messages, and we use the emails you submit only to analyze them for you.

If you are in the European Economic Area or the UK, our legal bases are performing our contract with you, our legitimate interest in running a secure and useful service, and our legal obligations.

## AI features

When AI verdicts are turned on, PhishGuard sends the text of a submitted email, together with the facts our checks extracted from it, to Anthropic, which runs the Claude model, to get a second opinion. We send only what the analysis needs. We don't use your content to train AI models, and we choose providers whose business terms say they won't train on it either. AI output can be wrong. Please review a verdict before you rely on it.

## Who we share it with

We do not sell your personal data, and we do not share it with advertisers for targeted advertising.

We share personal data only with:
- **Service providers** who run parts of the service for us, and only for that purpose: our hosting provider; Anthropic, for AI verdicts when they're turned on; RDAP lookup services such as rdap.org and DNS resolvers, which receive the domain names found in a submitted email (not the email itself) or entered in the sender check, so we can check how old a domain is and whether it receives mail; the DNS blocklists run by Spamhaus and SpamCop, which receive the domain names and the sending server's IP address found in a submitted email (not the email itself), or the domain you enter in the sender check, so we can check them for spam and abuse listings; abuse.ch, which receives the host names of links in a submitted email when the URLhaus check is turned on; and Google, when you connect Gmail.
- **Authorities**, when the law requires it or to protect the rights, safety or property of our users, ${O.shortName} or others.
- **A buyer or successor**, if ${O.shortName} is merged or sold. This policy would continue to protect your data.
- **Anyone else you tell us to.**

## How long we keep it

- Submitted emails and their results: 90 days, then deleted automatically. You can delete any of them sooner.
- Free checks: not stored. The daily counter holds only your IP address and a number, and expires after 24 hours.
- Your account: while it's open. When you delete your account in Settings, we delete it right away, along with every analysis and your Gmail connection.
- Sign-in sessions end when you sign out or after 12 hours.
- Server logs: a short time, normally no more than 90 days.

## How we protect it

Data is encrypted in transit (HTTPS). Passwords are hashed, and two-factor secrets and Gmail tokens are encrypted. Access is limited to the people who need it. Attachments in submitted emails are never opened and links are never visited. No system is perfectly secure. If a breach affects your personal data, we will tell you and the authorities as the law requires. Under Texas law, that is within 60 days.

## Your rights and choices

You can do these yourself at any time:
- download everything we hold about you (Settings > Your data > Download my data);
- delete any analysis, or delete your whole account;
- disconnect Gmail.

Wherever you live, you can also ask us to tell you what personal data we hold about you, correct it or delete it. Residents of states with privacy laws (including Texas, California, Colorado, Connecticut, Virginia and others) and of the EEA and UK may have more rights, such as data portability and the right to appeal our decision. Email [${O.email}](mailto:${O.email}) with "Privacy request" in the subject. We may need to confirm your identity. We answer within 45 days, and we won't treat you differently for using these rights. If we deny your request, you can appeal by replying to our answer. If you're still not satisfied, you can contact your state attorney general or, in the EEA and UK, your data protection authority.

## Children

PhishGuard is for adults and businesses. It is not meant for anyone under 18, and we don't knowingly collect data from children under 13. If you think a child gave us personal data, email us and we will delete it.

## Where data is stored

Your data is stored on the server that runs this PhishGuard service. Some of the providers listed above, including Anthropic and Google, process data in the United States. If you use PhishGuard from another country, you understand that your data may be transferred there.

## Changes to this policy

If we make a material change, we will update the date above and tell account holders in the app before the change takes effect.

## Contact

${CONTACT}
`;

export const terms = `
# Terms of Service

**Last updated: ${UPDATED}**

These terms are an agreement between you and ${O.name} ("${O.shortName}," "we," "us"), ${O.entity}, for your use of PhishGuard on this website (the "Service"). By creating an account or using the Service, you agree to these terms, our [Privacy Policy](/legal/privacy), our [Refund Policy](/legal/refunds) and our [Cookie Policy](/legal/cookies). If you use the Service for a company, you confirm that you can bind that company to these terms. If you don't agree, please don't use the Service.

## 1. Who can use it

You must be at least 18 and able to enter a contract. Accounts are by invitation from an administrator of this service. The free check and the demo on this website can be used without an account, and these terms apply to them too. Give us true account details and keep them up to date. You are responsible for your password and for everything that happens under your account. Tell us right away at [${O.email}](mailto:${O.email}) if you think someone else has used it.

## 2. Price

The Service, including the free check, is free. There are no paid plans, and we never ask for payment details. If we add paid plans, we will update these terms and our Refund Policy and tell account holders before anyone is charged.

## 3. Acceptable use

Don't use the Service to:
- break any law or anyone else's rights, including privacy and intellectual property rights;
- submit emails you aren't allowed to share, or other people's sensitive personal data without a lawful reason;
- build, test or improve phishing or other attacks against anyone;
- upload malware on purpose for any reason other than having it analyzed, or try to break into, overload, scrape or reverse-engineer the Service;
- share your account or resell the Service without our written OK.

We may suspend or close an account that breaks these rules, with notice when it's practical.

## 4. Your content

You keep ownership of the emails you submit and everything you create in the Service ("Your Content"). You give ${O.shortName} a limited permission to store and process Your Content only so that we can run the Service for you. You confirm that you have the right to submit Your Content.

## 5. Verdicts and your decisions

PhishGuard's verdicts come from automated checks and, when turned on, an AI model. **They can be wrong in both directions**: a dangerous email can look safe, and a genuine one can look like phishing. **You are responsible for what you do with an email**, including opening its links or attachments, replying to it or deleting it. The Service is a tool, not professional security advice, and ${O.shortName} does not guarantee that it will catch every threat.

## 6. Our property

The PhishGuard software is open source under the MIT License, and that license governs the code. These terms govern your use of this Service. The design and brand of this website belong to ${O.shortName} or its licensors.

## 7. Third-party services

The Service connects to services run by others (for example Google for Gmail import, Anthropic for AI verdicts, and domain lookup services). Their own terms apply to them, and ${O.shortName} is not responsible for them or for their availability.

## 8. Ending the agreement

You can stop using the Service and delete your account at any time in Settings. Download your data first if you want a copy: deleting your account deletes it right away. We may end or suspend your access if you break these terms, if the law requires it, or if we stop offering the Service. If we stop the Service for reasons other than your breach, we will give you reasonable notice so you can download your data.

## 9. No warranty

The Service is provided **"as is" and "as available."** To the fullest extent the law allows, ${O.shortName} disclaims all warranties, express or implied, including merchantability, fitness for a particular purpose, accuracy and non-infringement. We don't promise that the Service will be uninterrupted or error-free.

## 10. Limit of liability

To the fullest extent the law allows:
- ${O.shortName} will not be liable for any indirect, incidental, special, consequential or punitive damages, or for lost profits, revenue, data, contracts or business opportunities, even if we were told they were possible.
- ${O.shortName}'s total liability for all claims related to the Service is limited to **the amount you paid ${O.shortName} for the Service in the 12 months before the claim**, or $100 if you paid nothing.

Some places don't allow some of these limits, so they may not fully apply to you.

## 11. Indemnity

You agree to defend and hold ${O.shortName} harmless from claims, losses and costs (including reasonable attorneys' fees) that come from Your Content, your misuse of the Service, or your breaking these terms or the law.

## 12. Disputes

Please contact us first at [${O.email}](mailto:${O.email}). Most problems can be solved quickly that way. These terms are governed by the laws of ${O.governingLaw}, without regard to its conflict-of-law rules. Any lawsuit must be brought in the state or federal courts located in **${O.venue}**, and you and ${O.shortName} agree to those courts' jurisdiction. Either side may instead bring a qualifying claim in small-claims court. Any claim must be brought within one year after it arose, unless the law requires a longer period.

## 13. Changes to these terms

We may update these terms. If a change is material, we will show a notice in the app at least 15 days before it takes effect. If you keep using the Service after that, you accept the new terms.

## 14. Other terms

These terms, together with the policies linked above, are the whole agreement between you and ${O.shortName} about the Service. If a court finds part of them unenforceable, the rest still applies. If we don't enforce a term right away, we can still enforce it later. You may not transfer these terms without our consent. We may transfer them to a successor of our business.

## Contact

${CONTACT}
`;

export const refunds = `
# Refund Policy

**Last updated: ${UPDATED}**

PhishGuard is free. There are no paid plans and we never charge you, so there is nothing to refund.

If we add paid plans, this page will explain the trial, renewal, cancellation and refund rules before anyone is charged, and we will tell account holders in the app.

## Contact

Questions: [${O.email}](mailto:${O.email}).

${O.name} · ${O.postal}
`;

export const cookies = `
# Cookie Policy

**Last updated: ${UPDATED}**

This policy explains how PhishGuard on this website uses cookies and similar technologies, such as local storage.

## What cookies are

Cookies are small files a website stores in your browser. Some are needed for the site to work. Others help a business understand how the site is used or show ads.

## Cookies we use

PhishGuard sets only two cookies, and both are essential:
- **pg_session** keeps you signed in. It holds a random token and ends when you sign out or after 12 hours.
- **pg_csrf** protects your forms from being submitted by other websites (cross-site request forgery). It is deleted when you close your browser.

PhishGuard uses no analytics, advertising or tracking cookies, loads no third-party scripts, and stores nothing in your browser's local storage. That's why there is no cookie banner.

## Your choices

- Essential cookies can't be switched off in our settings, because the Service doesn't work without them. You can block them in your browser, but then sign-in will stop working.
- If we ever add a non-essential cookie, we will update this page and ask for your consent first, with equal "Accept" and "Reject" buttons. We will treat the Global Privacy Control signal from your browser as a "Reject."
- You can also delete cookies in your browser settings. Your browser's help pages explain how.

## Contact

Questions: [${O.email}](mailto:${O.email}). See also our [Privacy Policy](/legal/privacy).
`;
