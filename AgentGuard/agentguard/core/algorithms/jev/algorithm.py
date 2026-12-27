"""Factory without network access; all calls go through the host port."""
from ...jev_review import JevReviewAlgorithm


def create_algorithm(*, parameters_json):
    return JevReviewAlgorithm(parameters_json)
