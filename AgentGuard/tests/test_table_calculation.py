"""Deterministic operations, unknown values and source-cell lineage."""
import pytest


def table():
    return {'schema':[{'name':'name','type':'text'},{'name':'amount','type':'number'}],
        'rows':[['a','0.1'],['a','0.2'],['b',None]],
        'source_cells':[['source-A2','source-B2'],['source-A3','source-B3'],['source-A4','source-B4']]}


def test_decimal_sum_and_null_remain_exact_with_receipt_and_lineage():
    from agentguard.agent.table_operations import apply_operation,verify_calculation
    original=table();op={'kind':'group','group_by':['name'],'aggregates':[{'column':'amount','function':'sum','as':'total'}]}
    result=apply_operation(original,op)
    assert result['rows']==[['a','0.3'],['b',None]]
    assert set(result['source_cells'][0])=={'source-A2','source-B2','source-A3','source-B3'}
    assert verify_calculation(original,op,result) is True
    result['rows'][0][1]='999'
    with pytest.raises(ValueError):verify_calculation(original,op,result)


def test_unknown_formula_not_treated_as_zero_or_known_total():
    from agentguard.agent.table_operations import apply_operation
    value=table();value['rows'][1][1]={'unknown':True,'formula':'=SUM(B2:B3)'}
    result=apply_operation(value,{'kind':'aggregate','aggregates':[{'column':'amount','function':'sum','as':'total'}]})
    assert result['rows']==[[{'unknown':True}]]


def test_filter_select_sort_are_fixed_operations_without_eval():
    from agentguard.agent.table_operations import apply_operation
    selected=apply_operation(table(),{'kind':'filter','filters':[{'column':'amount','op':'gt','value':'0.15'}]})
    assert selected['rows']==[['a','0.2']]
    sorted_=apply_operation(table(),{'kind':'sort','column':'amount','descending':True})
    assert sorted_['rows']==[['a','0.2'],['a','0.1'],['b',None]]
    assert apply_operation(table(),{'kind':'select','columns':['amount']})['rows']==[['0.1'],['0.2'],[None]]
    for op in ({'kind':'eval','code':'import os'},{'kind':'aggregate','aggregates':[{'column':'amount','function':'eval','as':'x'}]}):
        with pytest.raises(ValueError):apply_operation(table(),op)


def test_join_expansion_is_checked_before_output_and_null_does_not_join():
    from agentguard.agent.table_operations import apply_operation
    t={'schema':[{'name':'key','type':'text'}],'rows':[['k']]*101,'source_cells':[['source-A1']]*101}
    op={'kind':'join','left_on':'key','right_on':'key'}
    with pytest.raises(ValueError):apply_operation(t,op,right=t)
    empty={'schema':[{'name':'key','type':'text'}],'rows':[[None]],'source_cells':[['source-A2']]}
    assert apply_operation(empty,op,right=empty)['rows']==[]


def test_huge_exponent_nonfinite_or_boolean_cannot_be_money():
    from agentguard.agent.table_operations import apply_operation
    op={'kind':'aggregate','aggregates':[{'column':'amount','function':'sum','as':'total'}]}
    for value in ('1e999999999','NaN','Infinity',True):
        t=table();t['rows'][0][1]=value
        with pytest.raises(ValueError):apply_operation(t,op)


def test_calculation_unknown_filter_is_explicit_and_original_input_is_not_changed():
    import copy
    from agentguard.agent.table_operations import apply_operation
    value=table();value['rows'][0][1]={'unknown':True};original=copy.deepcopy(value)
    result=apply_operation(value,{'kind':'filter','filters':[{'column':'amount','op':'gt','value':'0'}]})
    assert result['rows']==[['a','0.2']] and result['excluded_unknown_rows']==1
    assert value==original
