import assert from 'node:assert/strict';
import test from 'node:test';
import { globalJobController, JOB_STATUS } from '../core/investigators/live_job_controller.js';
import { LiveInspector } from '../core/investigators/live_inspector.js';

test('raw discovered link targets are returned only through a non-enumerable handoff', async () => {
  const originalValidate = Object.getOwnPropertyDescriptor(globalJobController, 'validateDestination');
  const originalSubmit = Object.getOwnPropertyDescriptor(globalJobController, 'submitJob');
  const inheritedValidate = globalJobController.validateDestination;
  const inheritedSubmit = globalJobController.submitJob;
  globalJobController.validateDestination = async () => ({ allowed: true, blockedReason: null, resolvedIps: ['203.0.113.5'] });
  globalJobController.submitJob = async () => ({ status: JOB_STATUS.COMPLETED, durationMs: 5, jobId: 'job-test', result: {
    status: 'SUCCESS', finalUrl: 'https://source.example.test/', httpStatus: 200,
    pageExtraction: { interactiveElements: [{ elementId: 'ACT-123', kind: 'link',
      destinationUrl: 'https://source.example.test/[path-redacted]', inspectionTargetUrl: 'https://source.example.test/information?token=private#section' }] }
  } });
  try {
    const result = await LiveInspector.inspect('https://source.example.test/', { caseId: 'case-test', timeoutMs: 1000 });
    assert.deepEqual(result.destinationTargets, [{ elementId: 'ACT-123', url: 'https://source.example.test/information?token=private#section' }]);
    assert.equal(Object.keys(result).includes('destinationTargets'), false);
    assert.equal(JSON.stringify(result).includes('token=private'), false);
    assert.equal(JSON.stringify(result).includes('inspectionTargetUrl'), false);
    assert.equal('inspectionTargetUrl' in result.pageExtraction.interactiveElements[0], false);
  } finally {
    if (originalValidate) Object.defineProperty(globalJobController, 'validateDestination', originalValidate);
    else { delete globalJobController.validateDestination; void inheritedValidate; }
    if (originalSubmit) Object.defineProperty(globalJobController, 'submitJob', originalSubmit);
    else { delete globalJobController.submitJob; void inheritedSubmit; }
  }
});
