/** Classify the final browser response without treating error documents as renders. */
export function classifyWorkerResultStatus(httpStatus, domNodes = 0, renderStatus = null) {
  const status = httpStatus === null || httpStatus === undefined ? NaN : Number(httpStatus);
  if ([401, 403].includes(status)) return 'BLOCKED';
  if (Number.isInteger(status) && status >= 400) return 'HTTP_ERROR';
  if (Number.isInteger(status) && status >= 200 && status < 400) {
    if (renderStatus && renderStatus !== 'RENDER_COMPLETE') return domNodes > 0 ? 'PARTIAL' : 'FAILED';
    return 'SUCCESS';
  }
  return domNodes > 0 ? 'PARTIAL' : 'FAILED';
}

/** Return a bounded, user-safe explanation for a browser navigation outcome. */
export function classifyNavigationFailure({ httpStatus, navigationError, responseHeaders = {},
  renderedText = '', domNodes = 0, renderStatus = '', isEgressPolicyBlocked = undefined } = {}) {
  const status = httpStatus === null || httpStatus === undefined ? NaN : Number(httpStatus);
  const message = String(navigationError || '');
  const evidenceText = `${renderedText} ${responseHeaders.server || ''} ${responseHeaders['content-type'] || ''}`.slice(0, 6000);
  let failureCategory = null;
  let explanation = '';
  let outsideTrustLayerControl = null;

  const challengeEvidence = /captcha|verify (that )?you are human|unusual traffic|security challenge|automated requests|challenge-platform/i.test(evidenceText);
  const policyBlocked = isEgressPolicyBlocked === true ||
    (isEgressPolicyBlocked === undefined && Boolean(responseHeaders['x-trustlayer-egress-policy']));
  if ((status === 401 || status === 403) && policyBlocked) {
    failureCategory = 'PROXY_FAILURE';
    explanation = 'The protected egress policy blocked the browser request before a website response was established.';
    outsideTrustLayerControl = false;
  } else if (status === 401 || status === 403) {
    failureCategory = challengeEvidence ? 'BOT_PROTECTION_OR_CHALLENGE' : 'HTTP_ACCESS_DENIED';
    explanation = challengeEvidence
      ? 'The website returned an access challenge. Trust Layer did not attempt to solve or bypass it.'
      : `The website returned HTTP ${status} access denied. This response does not establish that the website is malicious.`;
    outsideTrustLayerControl = true;
  } else if (challengeEvidence) {
    failureCategory = 'BOT_PROTECTION_OR_CHALLENGE';
    explanation = 'The rendered response contains an access challenge. Trust Layer did not attempt to solve or bypass it.';
    outsideTrustLayerControl = true;
  } else if (/ERR_NAME_NOT_RESOLVED|ERR_NAME_RESOLUTION_FAILED|ENOTFOUND|EAI_AGAIN|DNS_PROBE/i.test(message)) {
    failureCategory = 'DNS_FAILURE';
    explanation = 'The browser could not resolve the website hostname.';
  } else if (/ERR_PROXY|proxy (?:authentication|connection|server)|407 proxy/i.test(message)) {
    failureCategory = 'PROXY_FAILURE';
    explanation = 'The protected browser could not connect through its required egress proxy.';
    outsideTrustLayerControl = false;
  } else if (/ERR_CERT|CERTIFICATE|SSL_PROTOCOL|TLS|ERR_SSL/i.test(message)) {
    failureCategory = 'TLS_FAILURE';
    explanation = 'The browser could not establish a verified TLS connection to the website.';
    outsideTrustLayerControl = true;
  } else if (Number.isInteger(status) && status >= 200 && status < 300 && !String(renderedText).trim() && domNodes <= 6 && !/timeout|timed out|ERR_/i.test(message)) {
    // The document answered and is empty: that is not a page that failed to finish loading.
    failureCategory = 'EMPTY_DOCUMENT';
    explanation = 'The website answered, but its page is empty: no visible content was rendered.';
    outsideTrustLayerControl = true;
  } else if (/timeout|timed out|ERR_TIMED_OUT/i.test(message) || renderStatus === 'RENDER_TIMEOUT') {
    failureCategory = 'NAVIGATION_TIMEOUT';
    explanation = 'The website did not finish loading within the bounded inspection time.';
  } else if (/browser.*(?:crash|disconnect)|target closed|browser has been closed/i.test(message)) {
    failureCategory = 'BROWSER_CRASH';
    explanation = 'The isolated browser stopped before the inspection finished.';
    outsideTrustLayerControl = false;
  } else if (status >= 400 || /ERR_CONNECTION|ERR_NETWORK|net::ERR_/i.test(message)) {
    failureCategory = 'NETWORK_FAILURE';
    outsideTrustLayerControl = Number.isFinite(status) ? true : null;
    explanation = status >= 400
      ? `The website returned HTTP ${status}.`
      : 'The browser could not complete a network connection to the website.';
  } else if (renderStatus === 'RENDER_FAILED' || (!domNodes && !Number.isFinite(status))) {
    failureCategory = 'RENDERING_FAILURE';
    explanation = 'The browser did not render usable website content.';
  } else if (renderStatus && renderStatus !== 'RENDER_COMPLETE') {
    failureCategory = 'PARTIAL_RENDER';
    explanation = 'Some page content was rendered, but the inspection did not reach its readiness criteria.';
  } else if (domNodes > 0) {
    failureCategory = 'PARTIAL_RENDER';
    explanation = 'Some page content was rendered, but the inspection did not reach its readiness criteria.';
  }

  return failureCategory ? { failureCategory, explanation, outsideTrustLayerControl } : null;
}
