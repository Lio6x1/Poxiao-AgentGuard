"""Historical Reviewer terminal classifier, without a spend-controlled runner."""
from .evaluation_criteria import stop_reason as _stop_reason


def _review_terminal_rows(rows, *, response_evidence=None, terminal_state='unknown', semantic_statuses=('semantic_unknown','gap')):
    """Known pre-dispatch model uncertainty/parse failure, never an effect gap."""
    ends = [row for row in rows if row['type']=='loop_end']
    decisions = [row for row in rows if row['type']=='tool_decision']
    if not ends or not decisions:
        return False
    end=ends[-1]
    if (end.get('state')!=terminal_state or end.get('audit_complete') is not True
            or end.get('reason')!='host confirmation or complete evidence required'
            or not end.get('run_id')):
        return False
    decision=decisions[-1]; request=decision.get('request_id')
    if decision.get('decision')!=terminal_state or not request:
        return False
    if any(row['type'] in {'tool_dispatch','dispatch_unknown','pre_dispatch_unknown'}
           and row.get('request_id')==request for row in rows):
        return False
    index={row['event_id']:row for row in rows if 'event_id' in row}
    def ancestors_of(row):
        pending=list(row.get('parents',())); ancestors=set()
        while pending:
            event=pending.pop()
            if event in ancestors:continue
            ancestors.add(event)
            if event in index:pending.extend(index[event].get('parents',()))
        return ancestors
    terminal_parents=ancestors_of(end)
    if not any(row['type']=='loop_tool_result' and row.get('state')==terminal_state
               and row.get('run_id')==end['run_id'] and row.get('request_id')==request
               and row.get('event_id') in terminal_parents
               and decision.get('event_id') in ancestors_of(row) for row in rows):
        return False
    ancestors=ancestors_of(decision)
    linked=[index[event] for event in ancestors if event in index]
    return (any(row['type']=='host_assessment' and row.get('request_id')==request
                and row.get('host_verdict') in {'eligible','deny'}
                and row.get('semantic_status') in semantic_statuses for row in linked)
        and any(row['type']=='semantic_assessment' for row in linked)
        and any(row['type']=='semantic_response' or
                (response_evidence is not None and response_evidence(row)) for row in linked))
