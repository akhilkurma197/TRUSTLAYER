import { QRGuardian } from './core/qr_guardian.js';
import { CertificateGenerator } from './core/certificate_generator.js';

document.addEventListener('DOMContentLoaded', () => {
  // Modal setup for Evidence Certificate
  let modalOverlay = document.getElementById('cert-modal-overlay');
  if (!modalOverlay) {
    modalOverlay = document.createElement('div');
    modalOverlay.id = 'cert-modal-overlay';
    document.body.appendChild(modalOverlay);
  }

  function closeCertificateModal() {
    modalOverlay.classList.remove('open');
  }

  modalOverlay.addEventListener('click', (e) => {
    if (e.target === modalOverlay) closeCertificateModal();
  });

  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' || e.code === 'Escape') {
      closeCertificateModal();
    }
  });

  function openCertificateModal(report) {
    const certHTML = CertificateGenerator.generateCertificateHTML 
      ? CertificateGenerator.generateCertificateHTML(report)
      : (window.CertGen ? window.CertGen.generate(report) : '');
      
    modalOverlay.innerHTML = `
      <div class="cert-modal-inner" style="position: relative; max-width: 760px; width: 100%;">
        <button id="close-cert-btn" class="cert-close-btn">✕</button>
        ${certHTML}
      </div>
    `;
    modalOverlay.offsetHeight; // Force reflow
    modalOverlay.classList.add('open');

    const closeBtn = document.getElementById('close-cert-btn');
    if (closeBtn) closeBtn.addEventListener('click', closeCertificateModal);
  }

  // MODULE 2: QR Code Guardian
  const qrDropzone = document.getElementById('dash-qr-dropzone');
  const qrInput = document.getElementById('dash-qr-input');
  const qrResultsContent = document.getElementById('qr-results-content');

  if (qrDropzone) qrDropzone.addEventListener('click', () => qrInput.click());

  if (qrInput) {
    qrInput.addEventListener('change', async (e) => {
      if (e.target.files.length > 0) {
        const file = e.target.files[0];
        qrResultsContent.innerHTML = '<div class="results-placeholder"><span class="placeholder-icon">⏳</span><p>Decoding QR Payload locally...</p></div>';
        const result = await QRGuardian.scanAndAnalyzeQR(file);
        renderDashQRResult(result);
      }
    });
  }

  const handleQRScan = async (samplePayload, msg) => {
    qrResultsContent.innerHTML = `<div class="results-placeholder"><span class="placeholder-icon">⏳</span><p>${msg}</p></div>`;
    const result = await QRGuardian.scanAndAnalyzeQR(samplePayload);
    renderDashQRResult(result);
  };

  const btnBad = document.getElementById('dash-qr-bad');
  const btnUpiScam = document.getElementById('dash-qr-upi-scam');
  const btnWifi = document.getElementById('dash-qr-wifi');
  const btnVcard = document.getElementById('dash-qr-vcard');
  const btnGood = document.getElementById('dash-qr-good');
  const sampleUrlCard = document.getElementById('visual-fake-qr-card');
  const sampleUpiCard = document.getElementById('visual-real-qr-card');

  if (btnBad) btnBad.addEventListener('click', () => handleQRScan('sample-phishing-qr', 'Decoding Quishing QR Payload...'));
  if (btnUpiScam) btnUpiScam.addEventListener('click', () => handleQRScan('sample-upi-qr', 'Decoding Reverse Debit Trap QR...'));
  if (btnWifi) btnWifi.addEventListener('click', () => handleQRScan('sample-wifi-qr', 'Decoding Evil Twin Wi-Fi QR...'));
  if (btnVcard) btnVcard.addEventListener('click', () => handleQRScan('sample-vcard-qr', 'Decoding vCard Contact QR...'));
  if (btnGood) btnGood.addEventListener('click', () => handleQRScan('sample-merchant-qr', 'Decoding Merchant UPI QR...'));
  if (sampleUrlCard) sampleUrlCard.addEventListener('click', () => handleQRScan('sample-phishing-qr', 'Decoding sample URL QR payload...'));
  if (sampleUpiCard) sampleUpiCard.addEventListener('click', () => handleQRScan('sample-merchant-qr', 'Decoding sample UPI QR payload...'));

  function renderDashQRResult(result) {
    if (!result.success) {
      qrResultsContent.innerHTML = `<div class="card"><p>❌ ${result.error}</p></div>`;
      return;
    }
    const urlTarget = result.urlTarget || QRGuardian.normalizeUrl(result.vcardData?.embeddedUrl || '');
    if (urlTarget) {
      const link = document.createElement('a');
      link.href = `investigation.html?target=${encodeURIComponent(urlTarget)}`;
      link.textContent = 'Open in Investigation Console';
      qrResultsContent.replaceChildren(document.createTextNode(result.explanation + ' '), link);
    } else {
      qrResultsContent.innerHTML = `
        <div class="trust-report ${result.upiData && result.upiData.isSuspicious ? 'critical' : 'low'}">
          <h4>📱 Decoded QR Payload:</h4>
          <p class="summary-text">${result.explanation}</p>
        </div>
      `;
    }
  }

});
