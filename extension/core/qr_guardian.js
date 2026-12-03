export class QRGuardian {
  static async scanAndAnalyzeQR(source) {
    try {
      const rawPayload = await this.decodeQRPayload(source);
      if (!rawPayload) return { success: false, error: 'No valid QR code payload detected in the selected image.' };

      const payloadType = this.detectPayloadType(rawPayload);
      const urlTarget = payloadType === 'URL' ? this.normalizeUrl(rawPayload) : null;
      const upiData = payloadType === 'UPI_PAYMENT' ? this.parseUPIPaymentURI(rawPayload) : null;
      return {
        success: true,
        rawPayload,
        payloadType,
        urlTarget,
        upiData,
        explanation: urlTarget
          ? 'QR code contains a URL. Review it in the Investigation Console before opening it.'
          : (upiData ? `QR code contains a payment request for ${upiData.payeeName} (${upiData.payeeVpa}). Verify the recipient and amount before authorizing payment.` : `QR code contains ${payloadType.toLowerCase()} content.`)
      };
    } catch (error) {
      return { success: false, error: `QR scan failed: ${error.message}` };
    }
  }

  static async decodeQRPayload(source) {
    if (typeof source === 'string') return source;
    const image = await createImageBitmap(source);
    try {
      const canvas = document.createElement('canvas');
      canvas.width = image.width;
      canvas.height = image.height;
      const context = canvas.getContext('2d', { willReadFrequently: true });
      context.drawImage(image, 0, 0);
      const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
      if (typeof globalThis.jsQR === 'function') {
        return globalThis.jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: 'attemptBoth' })?.data || null;
      }
      if (typeof globalThis.BarcodeDetector === 'function') {
        const codes = await new globalThis.BarcodeDetector({ formats: ['qr_code'] }).detect(canvas);
        return codes[0]?.rawValue || null;
      }
      throw new Error('QR decoding is unavailable in this browser.');
    } finally {
      image.close?.();
    }
  }

  static detectPayloadType(payload) {
    const value = payload.trim();
    if (/^upi:\/\/pay/i.test(value)) return 'UPI_PAYMENT';
    if (/^https?:\/\//i.test(value) || /^[a-z0-9-]+\.[a-z]{2,}(\/.*)?$/i.test(value)) return 'URL';
    if (/^WIFI:/i.test(value)) return 'WIFI';
    if (/^BEGIN:VCARD/i.test(value)) return 'VCARD';
    return 'PLAIN_TEXT';
  }

  static normalizeUrl(payload) {
    const value = payload.trim();
    if (/^https?:\/\//i.test(value)) return value;
    if (/^[a-z0-9-]+\.[a-z]{2,}(\/.*)?$/i.test(value)) return `https://${value}`;
    return null;
  }

  static parseUPIPaymentURI(uri) {
    try {
      const params = new URL(uri).searchParams;
      return {
        payeeVpa: params.get('pa') || 'Unknown VPA',
        payeeName: params.get('pn') || 'Unknown Payee',
        amount: params.get('am') || 'Variable Amount',
        isSuspicious: !(params.get('pa') || '').includes('@')
      };
    } catch {
      return { payeeVpa: 'Malformed UPI URI', payeeName: 'Unknown Payee', amount: 'Unknown', isSuspicious: true };
    }
  }
}
