"""Contract-only integration: a discoverable device whose texts carry backend names, to test hub_mgmt's sanitiser."""
async def async_setup_entry(hass, entry):
    return True


async def async_unload_entry(hass, entry):
    return True
