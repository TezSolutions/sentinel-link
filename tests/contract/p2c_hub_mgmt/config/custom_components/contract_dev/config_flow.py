import voluptuous as vol
from homeassistant.config_entries import ConfigFlow


class ContractDevFlow(ConfigFlow, domain="contract_dev"):
    VERSION = 1

    async def _found(self, info):
        if info.get("uid"):
            await self.async_set_unique_id(info["uid"])
            self._abort_if_unique_id_configured()
        self.context["title_placeholders"] = {"name": info["name"]}
        self._name = info["name"]
        return await self.async_step_confirm()

    async def async_step_zeroconf(self, info):
        return await self._found(info)

    async def async_step_usb(self, info):
        return await self._found(info)

    async def async_step_bluetooth(self, info):
        return await self._found(info)

    async def async_step_confirm(self, user_input=None):
        errors = {}
        if user_input is not None:
            if user_input.get("host") == "bad":
                errors["base"] = "cannot_connect"
            elif user_input.get("host") == "oauth":
                return self.async_external_step(step_id="confirm", url="https://my.home-assistant.io/redirect/oauth?x=1")
            else:
                return self.async_create_entry(title="Home Assistant Connect ZBT-1", data={})
        return self.async_show_form(step_id="confirm", data_schema=vol.Schema({vol.Required("host"): str}), errors=errors,
                                    description_placeholders={"name": self._name, "docs": "https://www.home-assistant.io/integrations/x"})
