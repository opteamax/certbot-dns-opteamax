certbot-dns-opteamax
====================

Opteamax DNS Authenticator plugin for Certbot

This plugin automates the process of completing a ``dns-01`` challenge by
creating, and subsequently removing, TXT records using the Opteamax API.

The TXT records are created with a lifetime of one hour. If a run fails before
it can clean up, the API removes them from the zone automatically.


Installation
------------

::

    pip install git+https://github.com/plieven/certbot-dns-opteamax.git


Named Arguments
---------------

To start using DNS authentication for Opteamax, pass the following arguments on
certbot's command line:

========================================= =================================================================
``--authenticator dns-opteamax``          select the authenticator plugin (Required)

``--dns-opteamax-credentials``            Opteamax credentials
                                          INI file. (Required)
========================================= =================================================================


Credentials
-----------

Authenticate with an API token. Create one in the Opteamax
customer panel under *API-Tokens* and allow it the *DNS* area; tokens start with
``oxt_``. An example ``opteamax_credentials.ini`` file:

.. code-block:: ini

   dns_opteamax_token = oxt_your_api_token

Username and password (``dns_opteamax_username``, ``dns_opteamax_password``) are
no longer supported, because the legacy OXAPI is being shut down. Replace them
with an API token.

Keep the file private, e.g. ``chmod 600 opteamax_credentials.ini``.


Using your own API server
-------------------------

By default the plugin talks to ``https://api.opteam.ax/api/v2``. To run your own
server, use dnsmanager_, which provides the matching API. Set
``dns_opteamax_api_url`` in the credentials file, together with a token issued by
that server:

.. code-block:: ini

   dns_opteamax_token = your_api_token
   dns_opteamax_api_url = https://dns-api.example.com/api/v2

The URL includes the version path (``/api/v2``). Use ``https``, because the token
is sent with every request. The system must trust the server's certificate.

.. _dnsmanager: https://github.com/opteamax/dnsmanager


Examples
--------

To acquire a single certificate for ``example.com``:

.. code-block:: bash

   certbot certonly \
     --authenticator dns-opteamax \
     --dns-opteamax-credentials /etc/letsencrypt/.secrets/opteamax_credentials.ini \
     -d 'example.com'
