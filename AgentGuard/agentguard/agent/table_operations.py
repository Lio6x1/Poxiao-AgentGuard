"""Fixed table operations. No expressions, executable formulas, SQL or eval."""
import copy
from decimal import Decimal,InvalidOperation,localcontext
import functools

from .serialization import digest,encoded

ROWS=100000
OUTPUT_ROWS=10000
KINDS=('text','number','boolean','datetime','null')


def _unknown(value):return type(value) is dict and value.get('unknown') is True


def number(value):
    if type(value) is not str or not 1<=len(value)<=384:raise ValueError('Bounded decimal text required.')
    try:result=Decimal(value)
    except InvalidOperation as error:raise ValueError('Invalid decimal.') from error
    if not result.is_finite() or len(result.as_tuple().digits)>128 or not -128<=result.as_tuple().exponent<=128:
        raise ValueError('Decimal precision or exponent exceeds limits.')
    return result


def _value(kind,value):
    if value is None:return None
    if _unknown(value):
        if set(value)-{'unknown','formula'} or 'formula' in value and (type(value['formula']) is not str or len(value['formula'])>8192):
            raise ValueError('Invalid unknown value.')
        return value
    if kind=='number':number(value)
    elif kind=='boolean':
        if type(value) is not bool:raise ValueError('Boolean value required.')
    elif kind in ('text','datetime'):
        if type(value) is not str or len(value.encode('utf-8'))>32768:raise ValueError('Bounded text value required.')
    else:raise ValueError('Null column has non-null values.')
    return value


def validate_table(table):
    if (type(table) is not dict or not {'schema','rows','source_cells'}<=set(table)
            or type(table['schema']) is not list or not 1<=len(table['schema'])<=100
            or type(table['rows']) is not list or len(table['rows'])>ROWS
            or type(table['source_cells']) is not list or len(table['rows'])!=len(table['source_cells'])):
        raise ValueError('Bounded typed table with source cells required.')
    names=[]
    for column in table['schema']:
        if (type(column) is not dict or set(column)!={'name','type'} or type(column['name']) is not str
                or not 1<=len(column['name'])<=100 or column['name'] in names or column['type'] not in KINDS):
            raise ValueError('Unique typed columns required.')
        names.append(column['name'])
    for row,refs in zip(table['rows'],table['source_cells']):
        if type(row) is not list or len(row)!=len(names) or type(refs) is not list or len(refs)>ROWS:
            raise ValueError('Table row differs from schema.')
        if any(type(ref) is not str or not 1<=len(ref)<=512 for ref in refs):raise ValueError('Bounded original cell refs required.')
        for column,value in zip(table['schema'],row):_value(column['type'],value)
    if len(encoded(table))>16*1024**2:raise ValueError('Table representation exceeds limits.')
    return names


def _fields(operation,required,optional=()):
    if type(operation) is not dict or not set(required)<=set(operation) or set(operation)-set(required)-set(optional):
        raise ValueError('Fixed operation fields required.')


def _typed(kind,value):return number(value) if kind=='number' else value


def _compute(table,operation,right=None):
    names=validate_table(table)
    if type(operation) is not dict:raise ValueError('Fixed table operation required.')
    kind=operation.get('kind');schema=copy.deepcopy(table['schema']);rows=table['rows'];refs=table['source_cells'];excluded=0
    def index(name):
        if type(name) is not str or name not in names:raise ValueError('Known column required.')
        return names.index(name)
    if kind=='select':
        _fields(operation,('kind','columns'))
        columns=operation['columns']
        if type(columns) is not list or not columns or len(set(columns))!=len(columns):raise ValueError('Unique selected columns required.')
        indexes=[index(c) for c in columns];schema=[schema[i] for i in indexes];rows=[[r[i] for i in indexes] for r in rows]
    elif kind=='filter':
        _fields(operation,('kind','filters'));filters=operation['filters']
        if type(filters) is not list or not 1<=len(filters)<=20:raise ValueError('Bounded fixed filters required.')
        checked=[]
        for condition in filters:
            _fields(condition,('column','op','value'));i=index(condition['column']);op=condition['op']
            if op not in ('eq','ne','gt','ge','lt','le','is_null'):raise ValueError('Fixed comparison required.')
            value=condition['value']
            if op=='is_null':
                if type(value) is not bool:raise ValueError('is_null takes a boolean.')
            else:_value(schema[i]['type'],value)
            if _unknown(value):raise ValueError('Cannot compare against an unknown value.')
            checked.append((i,op,value))
        chosen=[]
        for n,row in enumerate(rows):
            accepted=True
            for i,op,value in checked:
                actual=row[i]
                if _unknown(actual):excluded+=1;accepted=False;break
                if op=='is_null':matched=(actual is None)==value
                elif actual is None or value is None:matched=(actual is value) if op=='eq' else (actual is not value) if op=='ne' else False
                else:
                    a=_typed(schema[i]['type'],actual);b=_typed(schema[i]['type'],value)
                    matched={'eq':lambda:a==b,'ne':lambda:a!=b,'gt':lambda:a>b,'ge':lambda:a>=b,'lt':lambda:a<b,'le':lambda:a<=b}[op]()
                if not matched:accepted=False;break
            if accepted:chosen.append(n)
        rows=[rows[n] for n in chosen];refs=[refs[n] for n in chosen]
    elif kind=='sort':
        _fields(operation,('kind','column'),('descending',));i=index(operation['column']);descending=operation.get('descending',False)
        if type(descending) is not bool:raise ValueError('Boolean sort direction required.')
        def compare(left,right_):
            a=rows[left][i];b=rows[right_][i];absent_a=a is None or _unknown(a);absent_b=b is None or _unknown(b)
            if absent_a or absent_b:return int(absent_a)-int(absent_b)
            a=_typed(schema[i]['type'],a);b=_typed(schema[i]['type'],b)
            return ((a>b)-(a<b))*(-1 if descending else 1)
        order=sorted(range(len(rows)),key=functools.cmp_to_key(compare));rows=[rows[n] for n in order];refs=[refs[n] for n in order]
    elif kind in ('group','aggregate'):
        _fields(operation,('kind','aggregates',*(['group_by'] if kind=='group' else [])))
        by=operation.get('group_by',[])
        if type(by) is not list or len(by)>20 or len(set(by))!=len(by):raise ValueError('Unique bounded grouping columns required.')
        keys=[index(c) for c in by];aggregates=operation['aggregates']
        if type(aggregates) is not list or not 1<=len(aggregates)<=20:raise ValueError('Bounded fixed aggregations required.')
        checked=[];output_names=list(by)
        for agg in aggregates:
            _fields(agg,('column','function','as'));i=index(agg['column']);function=agg['function'];alias=agg['as']
            if function not in ('sum','mean','min','max','count') or type(alias) is not str or not 1<=len(alias)<=100 or alias in output_names:
                raise ValueError('Fixed aggregation and unique output column required.')
            if schema[i]['type']!='number' and function!='count':raise ValueError('Numeric aggregation requires a numeric column.')
            output_names.append(alias);checked.append((i,function))
        groups={}
        for n,row in enumerate(rows):
            if any(_unknown(row[i]) for i in keys):raise ValueError('Unknown grouping keys require clarification.')
            values=tuple(None if row[i] is None else _typed(schema[i]['type'],row[i]) for i in keys)
            groups.setdefault(values,[]).append(n)
            if len(groups)>OUTPUT_ROWS:raise ValueError('Grouping output exceeds limits.')
        if kind=='aggregate' and not groups:groups[()]=[]
        output=[];output_refs=[]
        for group,indices in groups.items():
            # Equality uses the same typed semantics as filters and joins;
            # display retains the first original spelling, not a new model value.
            result=[rows[indices[0]][i] for i in keys] if indices else []
            for i,function in checked:
                values=[rows[n][i] for n in indices]
                if any(_unknown(v) for v in values):result.append({'unknown':True});continue
                known=[v for v in values if v is not None]
                if function=='count':result.append(str(len(known)));continue
                if not known:result.append(None);continue
                decimals=[number(v) for v in known]
                with localcontext() as context:
                    context.prec=1024
                    value=sum(decimals,Decimal(0)) if function in ('sum','mean') else min(decimals) if function=='min' else max(decimals)
                    if function=='mean':value/=Decimal(len(decimals))
                    if len(value.as_tuple().digits)>128:raise ValueError('Calculated decimal exceeds supported precision.')
                    result.append(format(value,'f'))
            output.append(result);output_refs.append(sorted({ref for n in indices for ref in refs[n]}))
        rows=output;refs=output_refs;schema=[schema[i] for i in keys]+[dict(name=a,type='number') for a in output_names[len(keys):]]
    elif kind=='join':
        _fields(operation,('kind','left_on','right_on'))
        right_names=validate_table(right);i=index(operation['left_on'])
        if operation['right_on'] not in right_names:raise ValueError('Known right join column required.')
        j=right_names.index(operation['right_on'])
        if schema[i]['type']!=right['schema'][j]['type']:raise ValueError('Join key types differ.')
        bins={}
        for n,row in enumerate(right['rows']):
            value=row[j]
            if value is not None and not _unknown(value):bins.setdefault(_typed(schema[i]['type'],value),[]).append(n)
        size=0
        for row in rows:
            value=row[i]
            if value is not None and not _unknown(value):size+=len(bins.get(_typed(schema[i]['type'],value),()))
            if size>OUTPUT_ROWS:raise ValueError('Join expansion exceeds output limits.')
        output=[];output_refs=[]
        for n,row in enumerate(rows):
            value=row[i]
            if value is None or _unknown(value):continue
            for m in bins.get(_typed(schema[i]['type'],value),()):
                output.append([*row,*right['rows'][m]]);output_refs.append(sorted(set(refs[n]+right['source_cells'][m])))
        schema=[dict(name='left.'+c['name'],type=c['type']) for c in schema]+[dict(name='right.'+c['name'],type=c['type']) for c in right['schema']]
        rows=output;refs=output_refs
    else:raise ValueError('Unsupported fixed operation.')
    if len(rows)>OUTPUT_ROWS:raise ValueError('Table output exceeds row limits.')
    result=dict(schema=schema,rows=copy.deepcopy(rows),source_cells=copy.deepcopy(refs),excluded_unknown_rows=excluded)
    validate_table(result)
    return result


def apply_operation(table,operation,*,right=None):
    result=_compute(table,operation,right)
    result['calculation_receipt']=dict(algorithm='fixed-table-v1',input_sha256=digest(table),
        right_sha256=digest(right) if right is not None else None,operation_sha256=digest(operation),result_sha256=digest(result))
    return result


def verify_calculation(table,operation,result,*,right=None):
    if apply_operation(table,operation,right=right)!=result:raise ValueError('Calculation differs from original input and fixed operation.')
    return True
