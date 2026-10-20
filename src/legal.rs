//! Legal pages. Adapted from the s3nomi gateway's TERMS_OF_SERVICE.md and the
//! s3nomi_app privacy/disclaimer documents for the paid $89/year plan.
//! Placeholders in square brackets MUST be filled in (and the text reviewed by
//! counsel) before taking real payments.

use leptos::prelude::*;
use leptos_meta::Title;

use crate::app::{PRICE_USD, QUOTA_GB};

pub const COMPANY: &str = "[Company Legal Name]";
pub const COMPANY_ADDRESS: &str = "[Company Physical Address]";
pub const GOVERNING_STATE: &str = "[State/Province]";
pub const LEGAL_EMAIL: &str = "legal@s3nomi.io";
pub const UPDATED: &str = "October 14, 2026";

#[component]
fn Clause(#[prop(into)] n: &'static str, children: Children) -> impl IntoView {
    view! { <p><strong>{n}" "</strong>{children()}</p> }
}

#[component]
pub fn Terms() -> impl IntoView {
    view! {
        <Title text="Terms of Service — S3nomi" />
        <article class="wrap section narrow prose legal">
            <h1>"Terms of Service"</h1>
            <p class="fine">"Last updated: "{UPDATED}</p>
            <p>
                "These Terms of Service (the \"Terms\") govern your use of the S3nomi storage service \
                 (the \"Service\") operated by "<strong>{COMPANY}</strong>" (\"we\", \"us\"). By \
                 subscribing, generating API keys, or using the Service through an S3 endpoint, a \
                 client tool such as the AWS CLI, or the S3nomi app, you agree to these Terms. If you \
                 do not agree, do not use the Service."
            </p>
            <nav aria-label="On this page" class="toc">
                <ul>
                    <li><a href="#service">"1. The Service"</a></li>
                    <li><a href="#accounts">"2. Accounts and credentials"</a></li>
                    <li><a href="#encryption">"3. Client-side encryption"</a></li>
                    <li><a href="#billing">"4. Subscription, fees and quota"</a></li>
                    <li><a href="#network">"5. The Autonomi network and data retention"</a></li>
                    <li><a href="#funding">"6. How subscription revenue is used"</a></li>
                    <li><a href="#liability">"7. Liability and warranties"</a></li>
                    <li><a href="#aup">"8. Acceptable use"</a></li>
                    <li><a href="#termination">"9. Suspension and termination"</a></li>
                    <li><a href="#disputes">"10. Governing law and disputes"</a></li>
                    <li><a href="#changes">"11. Changes and contact"</a></li>
                </ul>
            </nav>

            <h2 id="service">"1. The Service"</h2>
            <p>
                "S3nomi is an S3-compatible gateway that accepts your already-encrypted data, buffers \
                 it briefly on our servers, and stores it on the decentralized Autonomi \
                 peer-to-peer network. You can reach it through standard S3 tools and SDKs, or through \
                 the S3nomi app."
            </p>

            <h2 id="accounts">"2. Accounts and credentials"</h2>
            <Clause n="2.1">
                "Access requires an access key ID and secret access key that we issue to you after \
                 purchase."
            </Clause>
            <Clause n="2.2">
                "Keep your credentials confidential. Activity using your credentials is treated as \
                 yours. Do not share or resell them."
            </Clause>
            <Clause n="2.3">
                "Tell us promptly at "{LEGAL_EMAIL}" if you suspect your credentials were exposed."
            </Clause>

            <h2 id="encryption">"3. Client-side encryption"</h2>
            <Clause n="3.1">
                "Everything you upload must be encrypted on your side before it reaches us. The S3nomi \
                 app does this automatically. If you use other S3 tools, you must encrypt first, for \
                 example with AWS client-side encryption, an encrypted archive, or file-level \
                 encryption."
            </Clause>
            <Clause n="3.2">
                "We inspect payload headers and entropy, and reject content that appears to be \
                 unencrypted (for example plain PDFs, media files or archives) with an "
                <code>"AccessDenied"</code>" error."
            </Clause>
            <Clause n="3.3">
                <strong>
                    "We do not have, store, or have access to your encryption keys or passphrases, and \
                     we cannot recover or decrypt your data if you lose them. Lost keys mean permanent, \
                     unrecoverable data loss."
                </strong>
            </Clause>
            <Clause n="3.4">
                "Object and bucket names, object sizes and timestamps are visible to the gateway because \
                 it needs them to operate the service. Only the contents are encrypted. Do not put \
                 sensitive information in object names."
            </Clause>

            <h2 id="billing">"4. Subscription, fees and quota"</h2>
            <Clause n="4.1">
                "The plan costs "<strong>{format!("${PRICE_USD} per year")}</strong>" (USD) and \
                 includes "<strong>{format!("{QUOTA_GB} GB")}</strong>" of storage. This price is \
                 provisional during early access. We will give you at least 30 days' notice by email \
                 before any price change takes effect at your next renewal."
            </Clause>
            <Clause n="4.2">
                "Payments are processed by Stripe. We never see or store your full card details. The \
                 subscription renews automatically each year until you cancel. You can cancel at any \
                 time; access continues until the end of the term you have paid for."
            </Clause>
            <Clause n="4.3">
                "Fees are non-refundable except where required by law or stated otherwise in writing. \
                 You are responsible for applicable taxes."
            </Clause>
            <Clause n="4.4">
                "Your storage quota is a hard limit. Because storage on the Autonomi network is \
                 permanent and paid for upon commitment, deleting or overwriting (replacing) an \
                 object that has already been committed to the network does not refund or free up \
                 your storage quota, and replacing a committed object counts the new object's full \
                 size against your quota. Quota is only credited back when deleting or replacing \
                 an object that is still buffered in the local spool before network commitment, \
                 aborting an incomplete multipart upload, or when an upload fails before \
                 commitment. When your quota is reached, further writes are refused while reads and \
                 deletions continue to work. There are no overage charges. We also apply fair-use \
                 rate and bandwidth limits to protect the Service for everyone."
            </Clause>
            <Clause n="4.5">
                "If a payment fails, we may suspend write access after seven (7) days and will email \
                 you before doing so. Export your data before your term ends if you do not plan to \
                 renew."
            </Clause>

            <h2 id="network">"5. The Autonomi network and data retention"</h2>
            <Clause n="5.1">
                "Your encrypted data is stored across the decentralized Autonomi network. We do not \
                 operate or control that network and are not responsible for network-wide protocol \
                 changes, node outages or other events outside our own infrastructure."
            </Clause>
            <Clause n="5.2">
                "Uploads are first written to a temporary local spool and then sent to the network in \
                 the background. Until an upload is committed, it exists only on our infrastructure. \
                 You can request synchronous commits with the "<code>"x-s3nomi-sync: true"</code>" header. \
                 Spool files are deleted once the data is stored on the network."
            </Clause>
            <Clause n="5.3">
                "Data on a decentralized network can persist independently of our gateway. Deleting an \
                 object removes it from your account's index, but encrypted chunks may remain on \
                 network nodes. Because we cannot decrypt them and you hold the only keys, destroying \
                 your keys makes that data permanently unreadable."
            </Clause>
            <Clause n="5.4">
                "We keep an encrypted, authenticated record of changes on the network so your index \
                 can be rebuilt after a loss of our servers. This is a recovery aid, not a guarantee. \
                 Keep independent backups of anything important."
            </Clause>

            <h2 id="funding">"6. How subscription revenue is used"</h2>
            <p>
                "We intend to direct net proceeds from subscriptions, after payment processing, \
                 hosting and operating costs, to development of the "
                <code>"ant-node-sel4-multikernel-verified"</code>" project. This statement describes \
                 our intent. It is not a donation, investment or promise of specific deliverables, \
                 timelines or results, and it does not give you any ownership, voting or other rights \
                 in that project. Payments are not tax-deductible."
            </p>

            <h2 id="liability">"7. Liability and warranties"</h2>
            <Clause n="7.1">
                <strong>
                    "The Service is provided \"as is\" and \"as available\" without warranties of any \
                     kind, express or implied, including merchantability, fitness for a particular \
                     purpose, title, and non-infringement. We do not warrant that the Service will be \
                     uninterrupted, error-free or secure."
                </strong>
            </Clause>
            <Clause n="7.2">
                <strong>
                    "To the maximum extent permitted by law, our total liability for any claim relating \
                     to the Service is limited to the greater of the amount you paid us in the twelve \
                     (12) months before the claim arose or US $100."
                </strong>
            </Clause>
            <Clause n="7.3">
                <strong>
                    "We are not liable for indirect, incidental, special, consequential or punitive \
                     damages, including lost profits, revenue, goodwill, data loss or business \
                     interruption, however caused."
                </strong>
            </Clause>
            <Clause n="7.4">
                "Decentralized and cloud storage are subject to hardware failure and network \
                 disruption. You are strongly advised to keep independent backups. Some jurisdictions \
                 do not allow certain limitations, so parts of this section may not apply to you."
            </Clause>

            <h2 id="aup">"8. Acceptable use"</h2>
            <p>"You agree not to use the Service to:"</p>
            <ol>
                <li>"store or transmit material that violates applicable law;"</li>
                <li>
                    "store child sexual abuse material, malware, ransomware, botnet infrastructure or \
                     exploit payloads;"
                </li>
                <li>
                    "attempt to bypass authentication or security controls, probe for vulnerabilities \
                     without our written permission, or run denial-of-service attacks against the \
                     Service or the Autonomi network; or"
                </li>
                <li>"resell, sublicense or share your access credentials with third parties."</li>
            </ol>
            <p>"Violations may lead to immediate suspension without refund."</p>
            <h3>"Your responsibility for content"</h3>
            <p>
                "You are responsible for what you store and agree to indemnify us against third-party \
                 claims arising from your breach of these Terms, your content, your loss or compromise \
                 of keys, or your violation of others' rights or the law."
            </p>

            <h2 id="termination">"9. Suspension and termination"</h2>
            <p>
                "You may stop using the Service at any time. We may suspend or end access for breach of \
                 these Terms, non-payment, or legal necessity. Sections that by their nature should \
                 survive termination will survive."
            </p>

            <h2 id="disputes">"10. Governing law and disputes"</h2>
            <Clause n="10.1">
                "These Terms are governed by the laws of "{GOVERNING_STATE}", without regard to \
                 conflict-of-law rules."
            </Clause>
            <Clause n="10.2">
                "Disputes will be resolved by binding arbitration under the commercial arbitration \
                 rules of the American Arbitration Association, except that either party may seek \
                 relief in small-claims court."
            </Clause>
            <Clause n="10.3">
                <strong>
                    "You and we each agree to bring claims only in an individual capacity and not as a \
                     plaintiff or class member in any class or representative proceeding."
                </strong>
            </Clause>

            <h2 id="changes">"11. Changes and contact"</h2>
            <p>
                "We may update these Terms by posting the new version here or emailing you. Continued \
                 use more than thirty (30) days after notice means you accept the update."
            </p>
            <address>
                <strong>{COMPANY}</strong><br />
                {COMPANY_ADDRESS}<br />
                <a href=format!("mailto:{LEGAL_EMAIL}")>{LEGAL_EMAIL}</a>
            </address>
        </article>
    }
}

#[component]
pub fn Privacy() -> impl IntoView {
    view! {
        <Title text="Privacy Policy — S3nomi" />
        <article class="wrap section narrow prose legal">
            <h1>"Privacy Policy"</h1>
            <p class="fine">"Last updated: "{UPDATED}</p>
            <p class="lead">
                "Short version: your files are encrypted before they reach us, this website uses no \
                 analytics or advertising trackers, and we only keep what we need to run your account."
            </p>

            <h2>"What we collect"</h2>
            <ul>
                <li>
                    <strong>"Billing details."</strong>
                    " Stripe collects your payment information. We receive your email address, \
                     Stripe customer and subscription identifiers, and the plan you bought. We never \
                     see your full card number."
                </li>
                <li>
                    <strong>"Account and service data."</strong>
                    " Your access key ID, bucket names, object names, object sizes, timestamps and \
                     quota usage. The gateway needs these to run your storage."
                </li>
                <li>
                    <strong>"Operational logs."</strong>
                    " Request logs, including IP addresses, used to keep the service secure and to \
                     investigate abuse and outages. We keep them for a limited time."
                </li>
            </ul>

            <h2>"What we cannot see"</h2>
            <p>
                "The contents of your files. They are encrypted on your device with keys we never \
                 receive, so the gateway and the Autonomi network only handle ciphertext."
            </p>

            <h2>"This website and the app"</h2>
            <ul>
                <li>
                    "This website sets no tracking cookies and uses no analytics, advertising or \
                     fingerprinting scripts. It loads no third-party fonts or CDNs."
                </li>
                <li>
                    "The S3nomi app contains no analytics or telemetry. It talks only to the \
                     gateway endpoint you configure."
                </li>
                <li>
                    "When you go to checkout you leave this site for Stripe, which has its own privacy \
                     policy."
                </li>
            </ul>

            <h2>"How we use data"</h2>
            <p>
                "To provide and secure the service, process payments, provision your account, send \
                 account and billing emails, and meet legal obligations. We do not sell your \
                 personal data or use it for advertising."
            </p>

            <h2>"Who we share it with"</h2>
            <p>
                "Stripe (payments), our hosting providers, and the Autonomi network (which receives \
                 only encrypted chunks). We may disclose information if required by law."
            </p>

            <h2>"Deletion and your rights"</h2>
            <p>
                "You can ask us to access, correct or delete your account data, or to close your \
                 account, by emailing "<a href=format!("mailto:{LEGAL_EMAIL}")>{LEGAL_EMAIL}</a>
                ". Data already stored on the decentralized network may persist, but it is \
                 encrypted. Destroying your keys makes it permanently unreadable (cryptographic \
                 erasure). Depending on where you live, you may have additional rights under laws \
                 such as the GDPR or CCPA, and we will honor them."
            </p>

            <h2>"Contact"</h2>
            <address>
                <strong>{COMPANY}</strong><br />
                {COMPANY_ADDRESS}<br />
                <a href=format!("mailto:{LEGAL_EMAIL}")>{LEGAL_EMAIL}</a>
            </address>
        </article>
    }
}
