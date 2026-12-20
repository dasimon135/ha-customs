"""The card ships with the integration and is loaded as a Lovelace resource, once."""

from unittest.mock import patch

from homeassistant.components.lovelace.const import LOVELACE_DATA, MODE_YAML
from homeassistant.setup import async_setup_component

from custom_components.customs import frontend
from custom_components.customs.const import DOMAIN
from custom_components.customs.frontend import CARD_URL


def ours(hass) -> list[dict]:
    items = hass.data[LOVELACE_DATA].resources.async_items()
    return [item for item in items if item["url"].split("?")[0] == CARD_URL]


async def setup(hass) -> None:
    assert await async_setup_component(hass, "lovelace", {})
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()


async def test_the_card_is_served_without_any_config_entry(hass, hass_client):
    # A dashboard resource that answers with an error page breaks the whole dashboard's load.
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    response = await (await hass_client()).get(CARD_URL)
    assert response.status == 200
    assert "customs-card" in await response.text()


async def test_the_card_is_a_lovelace_resource(hass):
    # Lovelace waits for its resources before it renders a card; nothing waits for a frontend module URL.
    await setup(hass)
    assert [item["type"] for item in ours(hass)] == ["module"]


async def test_registering_again_adopts_the_existing_resource(hass):
    await setup(hass)
    assert await frontend.async_register_resource(hass, f"{CARD_URL}?v=new")
    await hass.async_block_till_done()
    assert [item["url"] for item in ours(hass)] == [f"{CARD_URL}?v=new"]


async def test_a_duplicate_resource_is_removed(hass):
    await setup(hass)
    resources = hass.data[LOVELACE_DATA].resources
    await resources.async_create_item({"res_type": "module", "url": f"{CARD_URL}?v=old"})
    assert await frontend.async_register_resource(hass, f"{CARD_URL}?v=now")
    assert len(ours(hass)) == 1


async def test_yaml_mode_falls_back_to_the_module_list(hass):
    assert await async_setup_component(hass, "lovelace", {})
    hass.data[LOVELACE_DATA].resource_mode = MODE_YAML
    hass.config.components.add("frontend")
    with patch.object(frontend, "add_extra_js_url") as add:
        assert await async_setup_component(hass, DOMAIN, {})
        await hass.async_block_till_done()
    add.assert_called_once()
    assert add.call_args.args[1].startswith(f"{CARD_URL}?v=")


async def test_without_the_frontend_nothing_is_added(hass):
    with patch.object(frontend, "add_extra_js_url") as add:
        assert await async_setup_component(hass, DOMAIN, {})
        await hass.async_block_till_done()
    add.assert_not_called()
