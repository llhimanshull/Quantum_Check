const form = document.querySelector('#scan-form');
const statusNode = document.querySelector('#status');
const results = document.querySelector('#results');

const text = (value) => value == null || value === '' ? 'Not available' : String(value);
const setText = (selector, value) => { const node = document.querySelector(selector); if (node) node.textContent = text(value); };
const safeDate = (value) => value ? new Date(value).toLocaleDateString() : 'Not available';

function findingCard(finding) {
  const card = document.createElement('article');
  card.className = 'finding-card';
  const title = document.createElement('div'); title.className = 'finding-title';
  const icon = document.createElement('span'); icon.className = 'finding-icon'; icon.setAttribute('aria-hidden', 'true'); icon.textContent = finding.id === 'certificate_chain' ? '01' : finding.id === 'server_leaf_key' ? '02' : '03';
  title.append(icon, document.createTextNode(finding.id === 'certificate_chain' ? 'Certificate path' : finding.id === 'server_leaf_key' ? 'Website certificate' : 'Connection encryption'));
  const heading = document.createElement('h4'); heading.textContent = text(finding.title);
  const copy = document.createElement('p'); copy.textContent = text(finding.explanation);
  const badge = document.createElement('span'); badge.className = `pill ${finding.status === 'no_p256_ca_key_observed' || finding.status === 'hybrid_negotiated_with_scanner_profile' ? 'good' : finding.status === 'inconclusive' || finding.status === 'mixed_inconclusive' || finding.status === 'unreachable' ? 'warn' : ''}`; badge.textContent = finding.status.replaceAll('_', ' ');
  card.append(title, heading, copy, badge);
  return card;
}

function renderCertificates(items) {
  const target = document.querySelector('#certificates'); target.replaceChildren();
  (items || []).forEach((cert) => {
    const article = document.createElement('article'); article.className = 'cert-item';
    const heading = document.createElement('strong'); heading.textContent = `${text(cert.position)} certificate`;
    const dl = document.createElement('dl');
    const pairs = [['Subject', cert.subject], ['Issuer', cert.issuer], ['Valid from', safeDate(cert.validFrom)], ['Valid until', safeDate(cert.validUntil)], ['Public key', `${text(cert.publicKeyAlgorithm)}${cert.curve ? ` (${cert.curve})` : ''}${cert.rsaModulusBits ? ` (${cert.rsaModulusBits} bits)` : ''}`], ['Signature', cert.signatureAlgorithm], ['SHA-256', cert.sha256Fingerprint]];
    pairs.forEach(([label, value]) => { const dt = document.createElement('dt'); dt.textContent = label; const dd = document.createElement('dd'); dd.textContent = text(value); dl.append(dt, dd); });
    article.append(heading, dl); target.append(article);
  });
}

function renderProbes(items) {
  const target = document.querySelector('#probes'); target.replaceChildren();
  const table = document.createElement('table');
  const head = document.createElement('thead'); const row = document.createElement('tr');
  ['Probe', 'Attempt', 'Result', 'Group', 'Detail'].forEach((label) => { const th = document.createElement('th'); th.textContent = label; row.append(th); }); head.append(row);
  const body = document.createElement('tbody');
  (items || []).forEach((probe) => { const tr = document.createElement('tr'); [probe.probe, probe.attempt, probe.success ? 'Completed' : 'Did not complete', probe.negotiatedGroup, probe.detail].forEach((value) => { const td = document.createElement('td'); td.textContent = text(value); tr.append(td); }); body.append(tr); });
  table.append(head, body); target.append(table);
}

function renderReport(report) {
  if (!report || !Array.isArray(report.findings) || !report.certificates || !report.keyExchange) throw new Error('The scanner response did not include the expected report sections.');
  const findings = report.findings;
  const byId = Object.fromEntries(findings.map((item) => [item.id, item]));
  const chain = byId.certificate_chain; const leaf = byId.server_leaf_key; const exchange = byId.key_exchange;
  if (!chain || !leaf || !exchange) throw new Error('The scanner response is missing one or more findings.');
  setText('#result-title', report.hostname);
  setText('#result-meta', `${report.distinctAddressesObserved} address${report.distinctAddressesObserved === 1 ? '' : 'es'} observed · point-in-time scan`);
  const hybrid = exchange.status === 'hybrid_negotiated_with_scanner_profile';
  const chainClear = chain.status === 'no_p256_ca_key_observed';
  const positive = Number(hybrid) + Number(chainClear);
  setText('#summary-copy', hybrid && chainClear ? 'This scan saw hybrid encryption offered by the server and no P-256 CA key in the certificate path it received. That is a useful signal for the transition, but it cannot guarantee what every visitor or browser will see.' : `This scan found ${positive} of two positive transition signals. Read each observation below; results can vary between servers and visitors.`);
  setText('#score-number', `${positive}/2`);
  setText('#score-caption', positive === 2 ? 'Both transition signals observed' : `${positive} of 2 positive signals observed`);
  setText('#hybrid-count', hybrid ? 'Observed' : exchange.status === 'mixed_inconclusive' ? 'Mixed' : 'Not observed');
  setText('#hybrid-help', hybrid ? 'Hybrid encryption was selected in the mixed-offer scan.' : 'See the connection finding for the scanner’s result.');
  setText('#chain-count', chainClear ? 'No P-256 CA seen' : chain.status === 'inconclusive' ? 'Unavailable' : 'P-256 CA seen');
  setText('#chain-help', chainClear ? 'In the certificate path returned to this scan.' : 'Based only on the certificate path returned to this scan.');
  for (const [id, isGood] of [['hybrid', hybrid], ['chain', chainClear]]) { const bar = document.querySelector(`#${id}-bar`); bar.style.width = isGood ? '100%' : '12%'; bar.className = `bar-fill ${isGood ? '' : 'warn'}`; }
  setText('#score-meaning', 'A count of two observations, not an overall security grade or browser trust decision.');
  document.querySelector('#findings').replaceChildren(...findings.map(findingCard));
  const ready = chainClear && hybrid && report.keyExchange.javaOpenSslFingerprintMatches === true && exchange.status !== 'mixed_inconclusive';
  const certificate = document.querySelector('#share-certificate'); certificate.hidden = !ready;
  if (ready) {
    setText('#certificate-domain', report.hostname);
    setText('#certificate-copy', 'This scan observed hybrid key exchange with the scanner profile and no ECDSA P-256 public key on a non-leaf certificate in the presented chain.');
    setText('#certificate-key-note', 'The website certificate’s server key is reported separately and is not the same as hybrid connection encryption.');
    setText('#certificate-stamp', `Observed ${new Date().toLocaleString()} · ${report.distinctAddressesObserved} address(es)`);
  }
  renderCertificates(report.certificates.certificates);
  const keyExchange = report.keyExchange;
  setText('#probe-summary', `Scanner-profile result: ${text(keyExchange.verdict).replaceAll('_', ' ')}. Capability probes: ${text(keyExchange.capabilityVerdict).replaceAll('_', ' ')}. Java/OpenSSL leaf fingerprint match: ${text(keyExchange.javaOpenSslFingerprintMatches)}.`);
  renderProbes(keyExchange.probes);
  setText('#observation-notice', report.observationNotice);
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = document.querySelector('#scan-button');
  const hostname = document.querySelector('#hostname').value.trim();
  statusNode.textContent = 'Scanning… this may take a little while.';
  statusNode.setAttribute('role', 'status'); button.disabled = true;
  results.hidden = true;
  let response;
  try {
    response = await fetch('/api/hostname/report/inspect', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' }, credentials: 'same-origin', body: JSON.stringify({ hostname }) });
  } catch (error) {
    statusNode.setAttribute('role', 'alert');
    statusNode.textContent = 'The scan request could not connect to this server. Confirm that the page and API are coming from the same running QuantumCheck container, then retry.';
    button.disabled = false;
    return;
  }
  try {
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.message || payload.error || `Scan request failed (${response.status}).`);
    renderReport(payload);
    statusNode.textContent = '';
    results.hidden = false;
    results.scrollIntoView({ behavior: 'smooth', block: 'start' });
    document.querySelector('#result-title').focus({ preventScroll: true });
  } catch (error) {
    statusNode.setAttribute('role', 'alert');
    statusNode.textContent = `The scanner responded, but the report could not be displayed: ${error.message}`;
  } finally { button.disabled = false; }
});

document.querySelector('#print-certificate').addEventListener('click', () => window.print());
document.querySelector('#copy-summary').addEventListener('click', async () => {
  const lines = [document.querySelector('#certificate-domain').textContent, document.querySelector('#certificate-copy').textContent, document.querySelector('#certificate-key-note').textContent, document.querySelector('#certificate-stamp').textContent, 'Point-in-time observation; not a browser guarantee or comprehensive security certification.'].join('\n');
  const button = document.querySelector('#copy-summary');
  try { await navigator.clipboard.writeText(lines); button.textContent = 'Copied'; setTimeout(() => { button.textContent = 'Copy summary'; }, 1800); }
  catch { button.textContent = 'Clipboard unavailable'; setTimeout(() => { button.textContent = 'Copy summary'; }, 1800); }
});
