"""Optional memory spelling preserves every original accepted capability."""
import pytest


@pytest.mark.parametrize('original',['none','office-v1','browser','general-search-browser-office-v1','project-git-general-search-browser-office-v1'])
@pytest.mark.parametrize('mode',['off','user','project'])
def test_memory_scope_composes_with_existing_tools(original,mode):
    from agentguard.agent.capabilities import with_memory,memory_mode,strip_memory
    from judge_ui.chat_office import has_office_tools
    from judge_ui.chat_search import has_search_tools
    from judge_ui.chat_browser_service import has_browser_tools
    from judge_ui.chat_projects import has_general_tools,project_tool_definitions
    result=with_memory(original,mode);assert memory_mode(result)==mode and strip_memory(result)==original
    for check in (has_office_tools,has_search_tools,has_browser_tools,has_general_tools):assert check(result)==check(original)
    if original.startswith('project'):assert project_tool_definitions(result)==project_tool_definitions(original)
