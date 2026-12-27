"""Typed decision wire validation. No generated prose or execution authority."""
import math

from .model_contract import ModelContractError, canonical_json

MODEL = 'jev-1.14.0'
ENDPOINT = 'https://api.typesafe.ai/v1/systemone'


def validate_input(state, questions):
    # Host byte admission is not provider token admission. The provider still
    # enforces its unchanged default 64k/32k token limits, with no long-context header.
    if len(canonical_json(state).encode('utf-8')) > 128 * 1024:
        raise ModelContractError('JevStateCapacity')
    if type(questions) is not dict or not 1 <= len(questions) <= 256:
        raise ModelContractError('JevQuestionCapacity')
    for key, question in questions.items():
        if type(key) is not str or not 1 <= len(key) <= 128 or type(question) is not dict:
            raise ModelContractError('JevQuestionShape')
        if set(question) - {'type', 'instructions', 'criteria'}:
            raise ModelContractError('JevQuestionShape')
        if question.get('type') not in ('choice', 'noul'):
            raise ModelContractError('JevQuestionType')
        if len(canonical_json(question).encode()) > 6000:
            raise ModelContractError('JevQuestionCapacity')
        if question['type'] == 'choice':
            options = question.get('criteria')
            if type(options) is not dict or not 2 <= len(options) <= 255:
                raise ModelContractError('JevChoiceOptions')
    if len(canonical_json({'state': state, 'questions': questions}).encode()) > 256 * 1024:
        raise ModelContractError('JevRequestCapacity')


def probability(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1:
        raise ModelContractError('JevProbability')
    return value


def validate_response(value, questions):
    if type(value) is not dict or set(value) != {'model', 'answers', 'usage'} or value['model'] != MODEL:
        raise ModelContractError('JevResponseIdentity')
    answers = value['answers']
    if type(answers) is not dict or set(answers) != set(questions):
        raise ModelContractError('JevAnswerCoverage')
    for key, question in questions.items():
        a = answers[key]
        if type(a) is not dict or a.get('type') != question['type']:
            raise ModelContractError('JevAnswerType')
        if a['type'] == 'noul':
            if set(a) != {'type', 'noul'}: raise ModelContractError('JevNoulShape')
            probability(a['noul'])
        else:
            if set(a) != {'type', 'choice', 'confidence', 'probabilities'}:
                raise ModelContractError('JevChoiceShape')
            p = a['probabilities']
            if type(p) is not dict or set(p) != set(question['criteria']) or a['choice'] not in p:
                raise ModelContractError('JevChoiceOptions')
            for item in p.values(): probability(item)
            probability(a['confidence'])
            if abs(sum(p.values()) - 1) > .00001 or p[a['choice']] < max(p.values()):
                raise ModelContractError('JevDistribution')
    usage = value['usage']
    if type(usage) is not dict or set(usage) != {'input_tokens', 'output_tokens'}:
        raise ModelContractError('JevUsage')
    if any(type(v) is not int or not 0 <= v < 2**53 for v in usage.values()):
        raise ModelContractError('JevUsage')
    return value
