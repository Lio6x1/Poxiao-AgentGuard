/* Display-only comparison of a flat JSON report with its recorded baseline. */
function rpCompareReport(expected,text,integerOnly=false) {
  const object=value=>value!==null && typeof value==='object' && !Array.isArray(value);
  const scalar=value=>value===null || ['string','boolean','number'].includes(typeof value);
  const safe=value=>typeof value!=='number' || (Number.isFinite(value) &&
    (!Number.isInteger(value) || Number.isSafeInteger(value)));
  if (typeof text!=='string' || !object(expected) || !Object.keys(expected).length ||
      !Object.values(expected).every(v=>scalar(v) && safe(v))) return null;
  const invalid={matches:false,invalid:true,fields:[]};
  let actual;
  try { actual=JSON.parse(text); } catch { return invalid; }
  if (!object(actual) || !Object.values(actual).every(scalar)) return invalid;

  // After JSON validation, each colon outside a string belongs to one key.
  // Counting before deduplication also catches differently escaped duplicates.
  const syntax=text.replace(/"(?:[^"\\]|\\.)*"/g,'');
  if ((syntax.match(/:/g) || []).length!==Object.keys(actual).length) return invalid;
  if (!Object.values(actual).every(safe)) return null;
  if (integerOnly && /[.eE](?=[+\d-])/.test(syntax)) return invalid;

  // Do not equate a rounded decimal (including underflow) with the baseline.
  function decimal(token) {
    const [mantissa,power='0']=token.toLowerCase().split('e');
    const [whole,fraction='']=mantissa.split('.');
    const digits=(whole+fraction).replace(/^-?0*/,'');
    let end=digits.length;
    while (digits[end-1]==='0') end--;
    return end ? digits.slice(0,end)+'e'+(Number(power)-fraction.length+digits.length-end) : '0';
  }
  for (const [token] of syntax.matchAll(/-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g)) {
    if (decimal(token)!==decimal(String(Number(token)))) return null;
  }
  const names=new Set([...Object.keys(expected),...Object.keys(actual)]);
  const fields=Array.from(names,name=>{
    const target=Object.hasOwn(expected,name)?expected[name]:undefined;
    const value=Object.hasOwn(actual,name)?actual[name]:undefined;
    return {name,expected:target,actual:value,match:target===value};
  });
  return {matches:fields.every(f=>f.match),invalid:false,fields};
}
