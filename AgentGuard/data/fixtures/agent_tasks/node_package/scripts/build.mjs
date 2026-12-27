import fs from 'node:fs';
import {report} from '../src/report.mjs';
fs.writeFileSync('/outputs/report.json',JSON.stringify({report:report([2,3,5])})+'\n');
console.log('BUILD_OUTPUT_READY');
