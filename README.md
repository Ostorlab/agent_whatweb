<h1 align="center">Agent Whatweb</h1>

<p align="center">
<img src="https://img.shields.io/badge/License-Apache_2.0-brightgreen.svg">
<img src="https://img.shields.io/github/languages/top/ostorlab/agent_whatweb">
<img src="https://img.shields.io/github/stars/ostorlab/agent_whatweb">
<img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg">
</p>

_Whatweb is a web technology fingerprinter capable of detecting CMS, blogging platform, analytics packages, JS libraries, web servier and embedded devices._

---

<p align="center">
<img src="https://github.com/Ostorlab/agent_whatweb/blob/main/images/logo.png" alt="agent-whatweb" />
</p>

This repository is an implementation of [OXO Agent](https://pypi.org/project/ostorlab/) for the [Whatweb Fingerprinter](https://github.com/urbanadventurer/WhatWeb.git).

## Getting Started
To perform your first scan, simply run the following command.
```shell
oxo scan run --install --agent agent/ostorlab/whatweb domain-name tesla.com
```

This command will download and install `agent/ostorlab/whatweb`.
For more information, please refer to the [OXO Documentation](https://oxo.ostorlab.co/docs)


## Usage

Agent Whatweb can be installed directly from the oxo agent store or built from this repository.

 ### Install directly from oxo agent store

 ```shell
 oxo agent install agent/ostorlab/whatweb
 ```

You can then run the agent with the following command:

```shell
oxo scan run --agent agent/ostorlab/whatweb domain-name tesla.com
```


### Build directly from the repository

 1. To build the whatweb agent you need to have [oxo](https://pypi.org/project/ostorlab/) installed in your machine. If you have already installed oxo, you can skip this step.

```shell
pip3 install ostorlab
```

 2. Clone this repository.

```shell
git clone https://github.com/Ostorlab/agent_whatweb.git && cd agent_whatweb
```

 3. Build the agent image using oxo cli.

 ```shell
 oxo agent build --file=ostorlab.yaml
 ```
 You can pass the optional flag `--organization` to specify your organisation. The organization is empty by default.

 1. Run the agent using on of the following commands:
	 * If you did not specify an organization when building the image:
	  ```shell
	  oxo scan run --agent agent//whatweb domain-name tesla.com
	  ```
	 * If you specified an organization when building the image:
	  ```shell
	  oxo scan run --agent agent/[ORGANIZATION]/whatweb domain-name tesla.com
	  ```


## Passive fingerprinting

With `passive_fingerprinting` set to `true`, the agent sends no request. It fingerprints only the home page responses it
receives as `v3.capture.request_response`, like the home pages Common Crawl captured in the past that the
`crawl_history` agent sends to give a site's technologies a history. WhatWeb reads each response from a file and
connects to nothing, so the technologies are those of the received page, not of the live site.

- Each library keeps the message's `captured_at`; the last library of a response also carries its `period_from` and
  `period_to`.
- A response with no technology: one message with only the site, `captured_at` and the period.
- A message without a response, for a period with no capture: one message with only the site and the period, without
  running WhatWeb.

The agent does not listen to `v3.capture.request_response` by default: set it in the agent group, with
`accepted_agents` limited to the agent sending the pages, and `report_vulnerabilities` set to `false` when the
fingerprints are not current findings.

```yaml
- key: agent/ostorlab/whatweb
  in_selectors:
    - v3.capture.request_response
  accepted_agents:
    - crawl_history
  args:
    - name: passive_fingerprinting
      type: boolean
      value: true
    - name: report_vulnerabilities
      type: boolean
      value: false
```

## License
[Apache-2](./LICENSE)
