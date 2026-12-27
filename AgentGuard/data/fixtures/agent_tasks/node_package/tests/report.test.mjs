import test from 'node:test';
import assert from 'node:assert/strict';
import {report} from '../src/report.mjs';
test('report uses total, currency and correct caption',()=>{
  assert.equal(report([2,3,5]),'总计：10元');
  assert.equal(report([]),'总计：0元');
});
