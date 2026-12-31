from types import SimpleNamespace

import pytest
from galaxy.api.types import SubscriptionGame

from plugin import SteamPlugin


@pytest.mark.asyncio
async def test_subscription_games_can_be_awaited_then_iterated():
    name = "Steam Family Sharing"
    context = object()
    batches = [
        [SubscriptionGame(game_id="1", game_title="First")],
        [SubscriptionGame(game_id="2", game_title="Second")],
    ]

    async def shared_games(subscription_name, received_context):
        assert subscription_name == name
        assert received_context is context
        for batch in batches:
            yield batch

    backend = SimpleNamespace(get_subscription_games=shared_games)
    plugin = SimpleNamespace(_backend=backend)

    # Galaxy's CollectionImporter awaits the method before consuming its batches.
    games = await SteamPlugin.get_subscription_games(plugin, name, context)
    assert [batch async for batch in games] == batches
