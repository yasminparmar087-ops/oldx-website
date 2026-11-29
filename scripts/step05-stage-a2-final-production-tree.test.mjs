import test from 'node:test';import assert from 'node:assert/strict';import {resolve} from 'node:path';
import {auditProductionTree} from './step05-four-role-package-tree.mjs';
for(const [role,count]of [['mediator',63],['backend',178]])test(role+': final export-array selection on exact isolated cached production tree',async()=>{
 assert.ok(process.env.OLDX_OFFLINE_DEPENDENCY_ROOT);const report=await auditProductionTree({root:resolve(process.env.OLDX_OFFLINE_DEPENDENCY_ROOT,role)});
 assert.equal(report.passed,true,JSON.stringify(report.errors));assert.equal(report.checked,count);
});
