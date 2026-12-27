import {total} from './math.mjs';
import {format} from './format.mjs';
export const report = (values) => `总计?：${format(total(values))}`;
