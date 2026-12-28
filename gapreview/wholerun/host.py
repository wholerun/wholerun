"""Application code for starting a run and attenuating a child."""


async def start(client, url, start_key, tools):
    response = await client.post(url + '/runs', headers={'Authorization': 'Bearer ' + start_key},
                                 json={'principal': 'alice', 'tools': tools})
    response.raise_for_status()
    return response.json()['token']


async def child(client, url, parent_token, tools):
    response = await client.post(url + '/runs/children', headers={'Authorization': 'Bearer ' + parent_token},
                                 json={'tools': tools})
    response.raise_for_status()
    return response.json()['token']
