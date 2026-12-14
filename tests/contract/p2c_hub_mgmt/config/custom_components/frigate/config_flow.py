"""Contract stub standing in for the NVR integration (its real name must never reach the portal)."""
import voluptuous as vol
from homeassistant.config_entries import ConfigFlow


class FrigateStubFlow(ConfigFlow, domain="frigate"):
    VERSION = 1

    async def async_step_zeroconf(self, info):
        await self.async_set_unique_id(info["uid"])
        self.context["title_placeholders"] = {"name": "Frigate"}
        return await self.async_step_user()

    async def async_step_user(self, user_input=None):
        return self.async_show_form(step_id="user", data_schema=vol.Schema({vol.Required("url", default="http://frigate:5000"): str}))
