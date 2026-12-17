#!/usr/bin/env python
"""
This module besapi provides a simple interface to the BigFix REST API.

MIT License
Copyright (c) 2014 Matt Hansen
Copyright (c) 2021 James Stewart
Maintained by James Stewart since 2021

Library for communicating with the BES (BigFix) REST API.
"""

import configparser
import copy
import datetime
import getpass
import hashlib
import importlib.resources
import json
import logging
import os
import random
import re
import site
import string
import sys
import threading
import urllib.parse
from xml.sax.saxutils import escape as xml_escape

import lxml.etree
import lxml.objectify
import requests
import urllib3.poolmanager

__version__ = "4.4.14"

besapi_logger = logging.getLogger("besapi")

# default requests timeout for each REST API request: (connect, read) seconds
# NOTE: long read timeout since some REST API calls, like exports, are slow
DEFAULT_TIMEOUT = (90, 600)

# Who answers session relevance posted to /api/query, see issue #30:
# BigFix Explorer if it is reachable, otherwise Web Reports. Explorer decodes
# the form body once, Web Reports twice. Without `%` in the relevance both
# evaluate the same text, so only relevance with `%` needs to know.
RELEVANCE_ENGINE_EXPLORER = "assume_explorer"
RELEVANCE_ENGINE_WEB_REPORTS = "web_reports"
# a JSON body query, which only Explorer answers:
RELEVANCE_JSON_BODY_TYPE = "application/json+relevance"
# the header of every answer an engine gives, saying which one answered:
RELEVANCE_ENGINE_HEADER = "x-bes-relevance-engine-type"
_RELEVANCE_ENGINE_TYPES = {
    "BigFix Explorer": RELEVANCE_ENGINE_EXPLORER,
    "BigFix Web Reports Server": RELEVANCE_ENGINE_WEB_REPORTS,
}
# relevance's escape for a `%` followed by two hex digits. Web Reports
# answers it wrongly, with no error, when encoded once: ("%2541") gives `A`.
_PERCENT_25_HEX = re.compile(r"%25[0-9A-Fa-f]{2}")

# pylint: disable=consider-using-f-string


def _reject_json_constant(constant):
    """Reject NaN and Infinity, which a server treats as relevance, not JSON."""
    raise ValueError(constant)


def _json_safe_relevance(relevance):
    """Put relevance that is also valid JSON, such as `"now"` or `1`, in parentheses.

    Explorer reads a form value that parses as JSON as a JSON query and
    answers HTTP 400 "Invalid JSON". Its parser is lenient (a leading BOM,
    control characters in strings). Parentheses don't change what the
    relevance means.
    """
    try:
        json.loads(
            relevance.lstrip("﻿"),
            strict=False,
            parse_constant=_reject_json_constant,
        )
    except ValueError:
        return relevance
    return f"({relevance})"


def quote_site_path(site_path):
    """Get a site path with its site name URL encoded, for a REST API URL.

    A site path is `<type>/<name>`, like `custom/Public/Mac`, or `master`.
    The `/` after the type separates path segments, but a `/`, `%`, `?` or
    `#` in the name must be encoded, or the server answers 404, see #31:
    `custom/Public/Mac` gives `custom/Public%2FMac`.

    An already encoded name, like `custom/Public%2FMac` or the server's own
    `Resource` form `custom/Public%2fMac`, is decoded first, so it is never
    encoded twice. So a name that really contains `%` followed by two hex
    digits can't be given as is: give it encoded, like `custom/50%2525`.
    """
    site_type, separator, site_name = str(site_path).partition("/")
    if not separator:
        # `master` has no name part
        return site_path
    site_name = urllib.parse.quote(urllib.parse.unquote(site_name), safe="")
    return f"{site_type}/{site_name}"


def _relevance_text(relevance):
    """Get relevance as text: bytes are UTF-8, as 4.4.6 quoted them."""
    if isinstance(relevance, bytes):
        return relevance.decode("utf-8")
    return relevance


def _relevance_form_value(relevance, engine, json_safe=True):
    """Get the form value of session relevance, encoded for an engine.

    Explorer decodes the form once, and needs relevance that is valid JSON
    in parentheses. Web Reports decodes it twice, so relevance with `%` is
    quoted once more here: requests quotes it too. It doesn't need the
    parentheses, which don't change what it evaluates: `json_safe` False
    leaves them out.
    """
    if engine == RELEVANCE_ENGINE_WEB_REPORTS:
        if json_safe:
            relevance = _json_safe_relevance(relevance)
        if "%" in relevance:
            return urllib.parse.quote(relevance, safe=":+")
        return relevance
    return _json_safe_relevance(relevance)


def _relevance_evaluated(value, engine):
    """Get the text an engine evaluates for a form value encoded for it."""
    if engine == RELEVANCE_ENGINE_WEB_REPORTS:
        return urllib.parse.unquote(value)
    return value


def _relevance_needs_resend(relevance, value, sent_for, answered_by):
    """Whether a form value encoded for one engine was answered by another wrongly.

    The encodings differ for relevance with `%`, and for relevance that is
    valid JSON, which Explorer needs in parentheses. Parentheses don't
    change what Web Reports evaluates.
    """
    if sent_for == answered_by:
        return False
    if "%" in relevance:
        return True
    return answered_by == RELEVANCE_ENGINE_EXPLORER and (
        value != _json_safe_relevance(relevance)
    )


def _relevance_engine_answering(response):
    """Get which engine answered a query from its header, or None if unknown."""
    headers = getattr(response, "headers", None) or {}
    value = headers.get(RELEVANCE_ENGINE_HEADER) or ""
    return _RELEVANCE_ENGINE_TYPES.get(value.strip())


def _xml_query_resource(result):
    """Get the Resource of an answer (the text the engine evaluated), or None.

    NOTE: reads only up to the Query tag instead of parsing the whole answer,
    which may be large. A full parse is the result's lazy besobj.
    """
    try:
        text = result.text
        data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
        parser = lxml.etree.XMLPullParser(events=("start",), tag="Query")
        for start in range(0, len(data), 8192):
            parser.feed(data[start : start + 8192])
            for _, query in parser.read_events():
                return query.get("Resource")
    except (lxml.etree.XMLSyntaxError, TypeError, AttributeError):
        return None
    return None


def _xml_query_resource_error(result):
    """Get the Resource (the text the engine evaluated) and Error of an answer.

    Returns (None, None) for a body that isn't a query answer.
    """
    try:
        query = lxml.etree.fromstring(result.text.encode("utf-8")).find("Query")
    except (lxml.etree.XMLSyntaxError, ValueError, AttributeError):
        return None, None
    if query is None:
        return None, None
    error = query.find("Error")
    return query.get("Resource"), None if error is None else (error.text or "")


def _normalize_resource(text):
    """Normalize whitespace as an XML parser does in an attribute value."""
    if text is None:
        return None
    return text.replace("\r\n", "\n").translate({9: " ", 10: " ", 13: " "})


def _json_query_answer(result):
    """Get a JSON query answer as a dict, or None if the body isn't one."""
    try:
        answer = json.loads(result.text)
    except (ValueError, TypeError):
        return None
    if isinstance(answer, dict) and "result" in answer:
        return answer
    return None


def _json_answer_ok(result):
    """Whether a JSON query answer has a result and no relevance error."""
    if result.request.status_code >= 400:
        return False
    answer = _json_query_answer(result)
    return answer is not None and "error" not in answer


def rand_password(length=20):
    """Get a random password."""

    all_safe_chars = string.ascii_letters + string.digits + "!#()*+,-.:;<=>?[]^_|~"

    # https://medium.com/analytics-vidhya/create-a-random-password-generator-using-python-2fea485e9da9
    password = "".join(random.sample(all_safe_chars, length))
    return password


def sanitize_txt(*args):
    """Clean arbitrary text for safe file system usage."""
    valid_chars = f"-_.() {string.ascii_letters}{string.digits}"

    sani_args = []
    for arg in args:
        sani_args.append(
            "".join(
                c
                for c in str(arg).replace("/", "-").replace("\\", "-").replace(" ", "_")
                if c in valid_chars
            )
            .encode("ascii", "ignore")
            .decode()
        )

    return tuple(sani_args)


def relevance_string_escape(value: str) -> str:
    """Escape text to embed inside a relevance "string literal".

    Relevance string literals use `%XX` escapes, so `%` itself must be
    escaped, as must `"` which would end the literal. Control characters
    (tab, newline, ...) are escaped so the relevance stays on one line.

    NOTE: `%XX` escapes are single bytes, so non-ASCII text is passed through
    unchanged. Relevance only accepts characters in the FXF character set,
    such as `é`; others, such as `✓`, are rejected by the evaluator however
    they are written.

    Verified with the BigFix client QnA, for example:
        length of "100%25" = 4, "a%22b" = a"b

    Example:
        f'bes sites whose(name of it = "{relevance_string_escape(site_name)}")'
    """
    escaped = []
    for char in value:
        if char in ("%", '"') or ord(char) < 0x20 or ord(char) == 0x7F:
            escaped.append(f"%{ord(char):02X}")
        else:
            escaped.append(char)
    return "".join(escaped)


def cdata_escape(text: str) -> str:
    """Make text safe to place inside `<![CDATA[ ... ]]>`.

    A literal `]]>` would end the CDATA section, so it is split across two.
    """
    return str(text).replace("]]>", "]]]]><![CDATA[>")


def elem2dict(node):
    """
    Convert an lxml.etree node tree into a dict.

    https://gist.github.com/jacobian/795571?permalink_comment_id=2981870#gistcomment-2981870
    """
    result = {}

    for element in node.iterchildren():
        # Remove namespace prefix
        key = element.tag.split("}")[1] if "}" in element.tag else element.tag

        # Process element as tree element if the inner XML contains non-whitespace content
        if element.text and element.text.strip():
            value = element.text
        else:
            value = elem2dict(element)
        if key in result:
            if type(result[key]) is list:
                result[key].append(value)
            else:
                tempvalue = result[key].copy()
                result[key] = [tempvalue, value]
        else:
            result[key] = value
    return result


# https://stackoverflow.com/questions/16159969/replace-all-text-between-2-strings-python
def replace_text_between(
    original_text, first_delimiter, second_delimiter, replacement_text
):
    """Replace text between delimiters.

    Each delimiter should only appear once.
    """
    leading_text = original_text.split(first_delimiter)[0]
    trailing_text = original_text.split(second_delimiter)[1]

    return (
        leading_text
        + first_delimiter
        + replacement_text
        + second_delimiter
        + trailing_text
    )


# https://github.com/jgstew/generate_bes_from_template/blob/bcc6c79632dd375c2861608ded3ae5872801a669/src/generate_bes_from_template/generate_bes_from_template.py#L87-L92
def parse_bes_modtime(string_datetime):
    """Parse datetime string to object."""
    # ("%a, %d %b %Y %H:%M:%S %z")
    return datetime.datetime.strptime(string_datetime, "%a, %d %b %Y %H:%M:%S %z")


def get_action_combined_relevance(relevances: list[str]):
    """Take array of ordered relevance clauses and return relevance string for
    action.
    """

    relevance_combined = ""

    if not relevances:
        return "False"
    if len(relevances) == 0:
        return "False"
    if len(relevances) == 1:
        return relevances[0]
    if len(relevances) > 0:
        for clause in relevances:
            if len(relevance_combined) == 0:
                relevance_combined = clause
            else:
                relevance_combined = (
                    "( " + relevance_combined + " ) AND ( " + clause + " )"
                )

    return relevance_combined


def get_target_xml(targets=None):
    """Get target XML based upon input.

    Input can be a single string:
        - starts with "<AllComputers>" if all computers should be targeted
        - Otherwise will be interpreted as custom relevance

    Input can be a single int:
        - Single Computer ID Target

    Input can be an array:
        - Array of Strings: ComputerName
        - Array of Integers: ComputerID
    """
    if targets is None or not targets:
        besapi_logger.warning("No valid targeting found, will target no computers.")
        # default if invalid:
        return "<CustomRelevance>False</CustomRelevance>"

    # if targets is int:
    if isinstance(targets, int):
        if targets == 0:
            raise ValueError(
                "Int 0 is not valid Computer ID, set targets to an array of strings of computer names or an array of ints of computer ids or custom relevance string or <AllComputers>"
            )
        return f"<ComputerID>{targets}</ComputerID>"

    # if targets is str:
    if isinstance(targets, str):
        # if targets string starts with "<AllComputers>":
        if targets.startswith("<AllComputers>"):
            if "false" in targets.lower():
                # In my testing, <AllComputers>false</AllComputers> does not work correctly
                return "<CustomRelevance>False</CustomRelevance>"
                # return "<AllComputers>false</AllComputers>"
            return "<AllComputers>true</AllComputers>"
        # treat as custom relevance:
        return f"<CustomRelevance><![CDATA[{cdata_escape(targets)}]]></CustomRelevance>"

    # if targets is array:
    if isinstance(targets, list):
        element_type = type(targets[0])
        if element_type is int:
            # array of computer ids
            return (
                "<ComputerID>"
                + "</ComputerID><ComputerID>".join(map(str, targets))
                + "</ComputerID>"
            )
        if element_type is str:
            # array of computer names
            return (
                "<ComputerName>"
                + "</ComputerName><ComputerName>".join(map(xml_escape, targets))
                + "</ComputerName>"
            )

    besapi_logger.warning("No valid targeting found, will target no computers.")

    # default if invalid:
    return "<CustomRelevance>False</CustomRelevance>"


# compiled XSD schemas, cached per thread:
_xsd_schemas_cache = threading.local()


def _get_xsd_schemas():
    """Load and compile the BES XML schemas, once per thread.

    NOTE: compiling them takes a few ms, and every REST API result is validated.
    Cached per thread since sharing lxml schema objects across threads is not
    guaranteed to be safe, and besapi is used from threads.
    """
    cached = getattr(_xsd_schemas_cache, "schemas", None)
    if cached is not None:
        return cached

    schemas = []
    for xsd in ["BES.xsd", "BESAPI.xsd", "BESActionSettings.xsd"]:
        schema_path = importlib.resources.files(__package__) / f"schemas/{xsd}"
        with schema_path.open("r") as xsd_file:
            xmlschema_doc = lxml.etree.parse(xsd_file)
        try:
            schemas.append(lxml.etree.XMLSchema(xmlschema_doc))
        except lxml.etree.XMLSchemaParseError as err:
            # this should only error if the XSD itself is malformed
            besapi_logger.error("ERROR with `%s`: %s", xsd, err)
            raise err

    _xsd_schemas_cache.schemas = tuple(schemas)
    return _xsd_schemas_cache.schemas


def validate_xsd(doc):
    """Validate results using XML XSDs."""
    try:
        xmldoc = lxml.etree.fromstring(doc)
    except BaseException:  # pylint: disable=broad-except
        return False

    # one schema may fail while another will validate
    return any(xmlschema.validate(xmldoc) for xmlschema in _get_xsd_schemas())


def validate_xml_bes_file(file_path):
    """Take a file path as input,
    read as binary data,.

    validate against XML schema

    returns True for valid XML
    returns False for invalid XML (or if file is not XML)
    """
    with open(file_path, "rb") as file:
        file_data = file.read()

    return validate_xsd(file_data)


def xml_elem_strip_namespace(elem):
    """Strip namespace."""
    clean_elem = lxml.etree.Element(elem.tag, attrib=elem.attrib)

    # Move the inner text and children over to the fresh element
    clean_elem.text = elem.text

    for child in elem:
        if not isinstance(child.tag, str):
            # comment or processing instruction: no namespace, copy as is
            clean_elem.append(copy.deepcopy(child))
            continue
        # Create a true, independent copy of the child element
        child_copy = xml_elem_strip_namespace(child)
        clean_elem.append(child_copy)

    return clean_elem


ACTIONSCRIPT_MIME_TYPE = "application/x-Fixlet-Windows-Shell"


def action_xml_from_bes_file(file_path, targets="<AllComputers>", action_id=None):
    """Create action XML from bes file with fixlet or task or singleaction.

    For a Fixlet or Task the `DefaultAction` is used, else the first `Action`,
    unless `action_id` names the `ID` of the action to use.

    The script keeps its source `MIMEType` (ActionScript if missing, the XSD
    default). Only ActionScript is wrapped in `// Start:` / `// End` comments,
    other script types are copied unchanged.

    Raises ValueError if the file has no usable script action.
    """
    # default to empty string:
    custom_relevance_xml = ""

    if not validate_xml_bes_file(file_path):
        raise ValueError("bes file is not valid according to XML Schema!")

    tree = lxml.etree.parse(file_path)

    # //BES/*[self::Task or self::Fixlet]/*[@id='elid']/name()
    bes_items = tree.xpath("//BES/*[self::Task or self::Fixlet or self::SingleAction]")
    if not bes_items:
        raise ValueError(f"bes file is not a Fixlet, Task or SingleAction: {file_path}")
    bes_item = bes_items[0]
    bes_type = str(bes_item.tag)

    besapi_logger.debug("BES Type: %s", bes_type)

    title = bes_item.findtext("Title")

    besapi_logger.debug("Title: %s", title)

    # the element holding ActionScript, SuccessCriteria and Settings:
    if bes_type == "SingleAction":
        if action_id is not None:
            raise ValueError(
                f"action_id {action_id!r} given, but a SingleAction has one action"
            )
        action_elem = bes_item
    else:
        actions = bes_item.findall("DefaultAction") + bes_item.findall("Action")
        if action_id is not None:
            actions = [elem for elem in actions if elem.get("ID") == action_id]
            if not actions:
                raise ValueError(
                    f"{bes_type} has no action with ID {action_id!r}: {title}"
                )
        if not actions:
            raise ValueError(f"{bes_type} has no action: {title}")
        action_elem = actions[0]

    actionscript_elem = action_elem.find("ActionScript")
    # normalizedString allows surrounding spaces; MIME types ignore case:
    mime_type = actionscript_elem.get("MIMEType", ACTIONSCRIPT_MIME_TYPE).strip()
    mime_type_key = mime_type.lower()
    actionscript = actionscript_elem.text or ""

    besapi_logger.debug("ActionScript MIMEType: %s", mime_type)
    besapi_logger.debug("ActionScript: %s", actionscript)

    # script types are application/*, for example text/x-uri opens a URL:
    if not mime_type_key.startswith("application/"):
        raise ValueError(f"action is not a script (MIMEType {mime_type}): {title}")

    if not actionscript.strip():
        raise ValueError(f"action has an empty ActionScript: {title}")

    if mime_type_key == ACTIONSCRIPT_MIME_TYPE.lower():
        actionscript = f"// Start:\n{actionscript}\n// End"

    mime_type_attr = xml_escape(mime_type, {'"': "&quot;"})

    success_criteria = action_elem.xpath("SuccessCriteria/@Option")
    if success_criteria:
        success_criteria = success_criteria[0]
    else:
        # set success criteria if missing: (default)
        success_criteria = "RunToCompletion"
        if bes_type == "Fixlet":
            # set success criteria if missing: (Fixlet)
            success_criteria = "OriginalRelevance"

    if success_criteria == "CustomRelevance":
        custom_relevance = action_elem.findtext("SuccessCriteria")

        custom_relevance_xml = f"<![CDATA[{cdata_escape(custom_relevance)}]]>"

    besapi_logger.debug("success_criteria: %s", success_criteria)

    relevance_clauses = bes_item.xpath("Relevance/text()")

    besapi_logger.debug("Relevances: %s", relevance_clauses)

    relevance_clauses_combined = get_action_combined_relevance(relevance_clauses)

    besapi_logger.debug("Relevance Combined: %s", relevance_clauses_combined)

    # get settings if found
    settings_xml_string = ""
    settings_xml = action_elem.find("Settings")
    if settings_xml is not None:
        # drop the xmlns:xsi copied from the source <BES> element:
        settings_xml = xml_elem_strip_namespace(settings_xml)
        settings_xml_string = lxml.etree.tostring(
            settings_xml, encoding="utf-8"
        ).decode("utf-8")

    action_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<BES xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="BES.xsd">
	<SingleAction>
		<Title>{xml_escape(title)}</Title>
		<Relevance><![CDATA[{cdata_escape(relevance_clauses_combined)}]]></Relevance>
		<ActionScript MIMEType="{mime_type_attr}"><![CDATA[{cdata_escape(actionscript)}]]></ActionScript>
		<SuccessCriteria Option="{success_criteria}">{custom_relevance_xml}</SuccessCriteria>{settings_xml_string}
		<Target>
            {get_target_xml(targets)}
        </Target>
	</SingleAction>
</BES>
"""

    besapi_logger.debug("Action XML:\n%s", action_xml)

    return action_xml


def get_bes_conn_using_env():
    """Get BESConnection using environment variables."""
    username = os.getenv("BES_USER_NAME")
    password = os.getenv("BES_PASSWORD")
    rootserver = os.getenv("BES_ROOT_SERVER")

    if username and password and rootserver:
        bes_conn = BESConnection(username, password, rootserver)
        if bes_conn:
            return bes_conn

    return None


def _read_config_value(configparser_instance, key, config_files):
    """Get a value of the `besapi` section, or None if it is missing.

    A value with a bare `%`, like a password, fails interpolation: it is
    read raw instead, with a warning naming the key, never the value, #28.
    Raw means all of it: in `a%%b%c` the `%%` stays `%%`. A reference to a
    missing key, `%(nope)s`, is read as written too.
    """
    try:
        return configparser_instance.get("besapi", key)
    except (configparser.NoSectionError, configparser.NoOptionError):
        return None
    except configparser.InterpolationError:
        besapi_logger.warning(
            "config value %s in %s is not valid interpolation syntax, "
            "using it as written. Escape `%%` as `%%%%` to avoid this.",
            key,
            config_files,
        )
        return configparser_instance.get("besapi", key, raw=True)


def get_bes_conn_using_config_file(conf_file=None):
    """
    Read connection values from config file.

    return besapi connection
    """
    config_paths = [
        "/etc/besapi.conf",
        os.path.expanduser("~/besapi.conf"),
        os.path.expanduser("~/.besapi.conf"),
        "besapi.conf",
    ]
    # if conf_file specified, then only use that:
    if conf_file:
        config_paths = [conf_file]

    # NOTE: interpolation stays on, so `%%` and `%(...)s` work as before,
    # but a value that fails to interpolate is read raw, see _read_config_value
    configparser_instance = configparser.ConfigParser()

    found_config_files = configparser_instance.read(config_paths)
    # NOTE: joined, not the list repr, which doubles Windows backslashes:
    config_files_text = ", ".join(found_config_files)

    if found_config_files:
        besapi_logger.info(
            "Attempting BESAPI Connection using config file: %s", config_files_text
        )
        values = {
            key: _read_config_value(configparser_instance, key, config_files_text)
            for key in ("BES_ROOT_SERVER", "BES_USER_NAME", "BES_PASSWORD")
        }

        if all(values.values()):
            return BESConnection(
                values["BES_USER_NAME"],
                values["BES_PASSWORD"],
                values["BES_ROOT_SERVER"],
            )

        # names only, never values:
        besapi_logger.debug(
            "config file %s is missing: %s",
            config_files_text,
            ", ".join(key for key, value in values.items() if not value),
        )

    return None


def get_bes_conn_interactive(
    user=None, password=None, root_server=None, force_prompt=False
):
    """Get BESConnection using interactive prompts."""

    if not (force_prompt or sys.__stdin__.isatty()):
        besapi_logger.error("No TTY available for interactive login!")
        return None

    print(
        "Attempting BESAPI Connection using interactive prompts. Use Ctrl-C to cancel."
    )
    try:
        if not user:
            user = str(input("User [%s]: " % getpass.getuser())).strip()
        if not user:
            user = getpass.getuser()

        if not root_server:
            root_server = str(
                input("Root Server (ex. %s): " % "https://localhost:52311")
            ).strip()
        if not root_server or root_server == "":
            print("Root Server is required, try again!")
            return get_bes_conn_interactive(
                user=user,
                password=password,
                root_server=None,
                force_prompt=force_prompt,
            )

        if not password:
            password = str(
                getpass.getpass(f"Password for {user}@{root_server}: ")
            ).strip()

        if not password or password == "":
            print("Password is required, try again!")
            return get_bes_conn_interactive(
                user=user,
                password=None,
                root_server=root_server,
                force_prompt=force_prompt,
            )
    except (KeyboardInterrupt, EOFError):
        print("\nLogin cancelled.")
        return None

    try:
        return BESConnection(user, password, root_server)
    except requests.exceptions.HTTPError as err:
        print("Bad Username or Bad Password, Try again!")
        besapi_logger.debug(err)
        print("    BES_ROOT_SERVER: ", root_server)
        return get_bes_conn_interactive(
            user=None, password=None, root_server=root_server, force_prompt=force_prompt
        )
    except requests.exceptions.ConnectionError as err:
        print("Bad Root Server Specified, Try again!")
        besapi_logger.debug("Connection Error: %s", err)
        print("      BES_USER_NAME: ", user)
        print("BES_PASSWORD length: ", len(password))
        return get_bes_conn_interactive(
            user=user, password=password, root_server=None, force_prompt=force_prompt
        )
    except Exception as e:  # pylint: disable=broad-except
        besapi_logger.error("Error occurred while establishing BESConnection: %s", e)
        return None


# https://docs.python-requests.org/en/latest/user/advanced/#transport-adapters
class HTTPAdapterBlocksize(requests.adapters.HTTPAdapter):
    """Custom HTTPAdapter for requests to override blocksize
    for Uploading or Downloading large files.
    """

    def __init__(self, blocksize=1000000, **kwargs):
        self.blocksize = blocksize
        super().__init__(**kwargs)

    # override init_poolmanager from regular HTTPAdapter
    # https://stackoverflow.com/questions/22915295/python-requests-post-and-big-content/22915488#comment125583017_22915488
    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        """Initializes a urllib3 PoolManager.

        This method should not be called from user code, and is only
        exposed for use when subclassing the
        :class:`HTTPAdapter <requests.adapters.HTTPAdapter>`.

        :param connections: The number of urllib3 connection pools to cache.
        :param maxsize: The maximum number of connections to save in the pool.
        :param block: Block when no free connections are available.
        :param pool_kwargs: Extra keyword arguments used to initialize the Pool Manager.
        """
        # save these values for pickling
        self._pool_connections = connections
        self._pool_maxsize = maxsize
        self._pool_block = block

        try:
            self.poolmanager = urllib3.poolmanager.PoolManager(
                num_pools=connections,
                maxsize=maxsize,
                block=block,
                blocksize=self.blocksize,
                **pool_kwargs,
            )
        except Exception:  # pylint: disable=broad-except
            self.poolmanager = urllib3.poolmanager.PoolManager(
                num_pools=connections,
                maxsize=maxsize,
                block=block,
                **pool_kwargs,
            )


class BESConnection:
    """BigFix RESTAPI connection abstraction class."""

    def __init__(
        self,
        username,
        password,
        rootserver,
        verify=False,
        timeout=DEFAULT_TIMEOUT,
        raise_for_status=False,
    ):
        """Create a connection to the BigFix REST API.

        Arguments:
            timeout: default `timeout` for each request, as used by
                `requests`, such as 60 or (connect, read). A timeout passed to a
                request wins. Defaults to DEFAULT_TIMEOUT, None means requests
                wait indefinitely.
            raise_for_status: if True, raise requests.HTTPError for 4xx / 5xx
                responses instead of returning them. 403 always raises
                PermissionError. NOTE: session relevance errors are returned
                with HTTP 200, see session_relevance_array(raise_errors=True).
        """
        if not verify:
            # disable SSL warnings
            requests.packages.urllib3.disable_warnings()  # pylint: disable=no-member
        self.verify = verify
        self.timeout = timeout
        self.raise_for_status = raise_for_status
        self.last_connected = None

        self.username = username
        self.session = requests.Session()
        self.session.auth = (username, password)

        # # configure retries for requests
        # retry = requests.adapters.Retry(
        #     total=2,
        #     backoff_factor=0.1,
        #     # status_forcelist=[500, 502, 503, 504],
        # )

        # # mount the HTTPAdapter with the retry configuration
        # self.session.mount("https://", requests.adapters.HTTPAdapter(max_retries=retry))

        # store if connection user is main operator
        self.is_main_operator = None

        self.webreports_info_xml = None

        # which engine answers session relevance, learned from answers, and
        # whether the last answer said so in its header. NOTE: kept per
        # connection, even when two connections compare equal.
        self._relevance_engine = None
        self._relevance_engine_header = None

        # use a sitepath context if none specified when required.
        self.site_path = "master"

        # if not provided, add on https://
        if not rootserver.startswith("http"):
            rootserver = "https://" + rootserver
        # if port not provided, add on the default :52311
        if not rootserver.count(":") == 2:
            rootserver = rootserver + ":52311"

        self.rootserver = rootserver
        try:
            # get root server port
            self.rootserver_port = int(rootserver.split("://", 1)[1].split(":", 1)[1])
        except BaseException:  # pylint: disable=broad-except
            # if error, assume default
            self.rootserver_port = 52311

        self.login()

    def __repr__(self):
        """Object representation."""
        # https://stackoverflow.com/a/2626364/861745
        return f"Object: besapi.BESConnection( username={self.username}, rootserver={self.rootserver} )"

    def _identity(self):
        """The fields that make two connections equal, without the password."""
        return (self.rootserver, self.username, self.verify)

    def __eq__(self, other):
        """Same root server, username and verify, ignoring the password."""
        if not isinstance(other, BESConnection):
            return NotImplemented
        return self._identity() == other._identity()

    def __hash__(self):
        """Hash of the fields __eq__ compares.

        NOTE: changing rootserver, username or verify changes the hash, so don't
        change them while the connection is a dict key or in a set.
        """
        return hash(self._identity())

    def __del__(self):
        """Cleanup on deletion of instance."""
        self.logout()
        self.session.auth = None

    def __bool__(self):
        """Get true or false."""
        return self.login()

    def url(self, path):
        """Get absolute URL."""
        if path.startswith(self.rootserver):
            url = path
        else:
            url = f"{self.rootserver}/api/{path}"

        return url

    def _to_result(self, response):
        """Wrap a response as a RESTResult, raising for errors if configured."""
        # NOTE: RESTResult raises PermissionError for 403 first
        result = RESTResult(response)
        if self.raise_for_status:
            response.raise_for_status()
        return result

    def get(self, path="help", **kwargs):
        """HTTP GET request."""
        kwargs.setdefault("timeout", self.timeout)
        self.last_connected = datetime.datetime.now()
        return self._to_result(
            self.session.get(self.url(path), verify=self.verify, **kwargs)
        )

    def post(self, path, data, validate_xml=None, **kwargs):
        """HTTP POST request."""
        kwargs.setdefault("timeout", self.timeout)

        # if validate_xml is true, data must validate to XML schema
        # if validate_xml is false, no schema check will be made
        if validate_xml:
            if not validate_xsd(data):
                err_msg = "data being posted did not validate to XML schema. If expected, consider setting validate_xml to false."
                if validate_xml:
                    besapi_logger.error(err_msg)
                    raise ValueError(err_msg)

                # this is intended it validate_xml is None, but not used currently
                besapi_logger.warning(err_msg)

        self.last_connected = datetime.datetime.now()
        return self._to_result(
            self.session.post(self.url(path), data=data, verify=self.verify, **kwargs)
        )

    def put(self, path, data, validate_xml=None, **kwargs):
        """HTTP PUT request."""
        kwargs.setdefault("timeout", self.timeout)
        self.last_connected = datetime.datetime.now()

        # if validate_xml is true, data must validate to XML schema
        # if validate_xml is false, no schema check will be made
        if validate_xml:
            if not validate_xsd(data):
                err_msg = "data being put did not validate to XML schema. If expected, consider setting validate_xml to false."
                if validate_xml:
                    besapi_logger.error(err_msg)
                    raise ValueError(err_msg)

                # this is intended it validate_xml is None, but not used currently
                besapi_logger.warning(err_msg)

        return self._to_result(
            self.session.put(self.url(path), data=data, verify=self.verify, **kwargs)
        )

    def delete(self, path, **kwargs):
        """HTTP DELETE request."""
        kwargs.setdefault("timeout", self.timeout)
        self.last_connected = datetime.datetime.now()
        return self._to_result(
            self.session.delete(self.url(path), verify=self.verify, **kwargs)
        )

    def am_i_main_operator(self):
        """Check if the current user is the main operator user."""
        if self.is_main_operator is None:
            try:
                self.webreports_info_xml = self.get("webreports")
                self.is_main_operator = True
            except PermissionError:
                self.is_main_operator = False
            except Exception as err:  # pylint: disable=broad-except
                besapi_logger.error("Error checking if main operator: %s", err)
                self.is_main_operator = None

        if self.is_main_operator is not None:
            return self.is_main_operator

    def _get_relevance_engine(self):
        """Get which engine is assumed to answer session relevance."""
        return self._relevance_engine or RELEVANCE_ENGINE_EXPLORER

    def _set_relevance_engine(self, engine):
        """Remember which engine answered session relevance."""
        if engine != self._get_relevance_engine():
            besapi_logger.debug("Session relevance is now answered by: %s", engine)
        self._relevance_engine = engine

    def _learn_relevance_engine(self, response):
        """Learn which engine answered a form query from its header.

        Returns that engine, or None for an answer without the header, such
        as from an older server or an error page from a proxy.
        """
        engine = _relevance_engine_answering(response)
        self._relevance_engine_header = engine is not None
        if engine is not None:
            self._set_relevance_engine(engine)
        return engine

    def _relevance_value(self, relevance, engine):
        """Get the form value of relevance for an engine, see _relevance_form_value().

        NOTE: relevance that is valid JSON is sent as is only when an answer's
        header said Web Reports answers. A guess may be wrong, and Explorer
        answers it with HTTP 400.
        """
        return _relevance_form_value(
            relevance, engine, json_safe=not self._relevance_engine_header
        )

    def _post_relevance_form(self, value, output=None, **kwargs):
        """Post a session relevance form value, see _relevance_form_value()."""
        data = {"relevance": value}
        if output:
            data["output"] = output
        return self.post("query", data=data, **kwargs)

    def _post_relevance_json_body(self, relevance, **kwargs):
        """Post session relevance as a JSON body, which only Explorer answers."""
        headers = dict(kwargs.pop("headers", None) or {})
        headers["Content-Type"] = RELEVANCE_JSON_BODY_TYPE
        return self.post(
            "query",
            data=json.dumps({"relevance": relevance}),
            headers=headers,
            **kwargs,
        )

    def _try_relevance_form(self, value, output=None, **kwargs):
        """Post a session relevance form value: (result, None) or (None, HTTPError)."""
        try:
            return self._post_relevance_form(value, output, **kwargs), None
        except requests.HTTPError as err:
            return None, err

    def _post_relevance(self, relevance, output=None, engine=None, **kwargs):
        """Post session relevance encoded for the engine that answers.

        It is encoded for `engine`, by default the one assumed. If the
        answer's header says another engine answered, which needs another
        encoding, it is sent once more, encoded for that engine.

        Returns (result, http_error, sent_for, value, answered_by):
        http_error is the HTTPError of the answer under raise_for_status,
        sent_for the engine the answer was encoded for, value the form value
        sent, and answered_by the engine its header names, or None for no
        header: then the caller checks it.
        """
        sent_for = engine or self._get_relevance_engine()
        value = self._relevance_value(relevance, sent_for)
        result, error = self._try_relevance_form(value, output, **kwargs)
        answered_by = self._learn_relevance_engine(
            result.request if result is not None else error.response
        )
        if answered_by is None or not _relevance_needs_resend(
            relevance, value, sent_for, answered_by
        ):
            return result, error, sent_for, value, answered_by

        besapi_logger.debug("Sending session relevance again for: %s", answered_by)
        sent_for = answered_by
        value = self._relevance_value(relevance, sent_for)
        result, error = self._try_relevance_form(value, output, **kwargs)
        # NOTE: no further retry, even if another engine answered this time
        answered_by = self._learn_relevance_engine(
            result.request if result is not None else error.response
        )
        return result, error, sent_for, value, answered_by

    def _retry_other_encoding(
        self, relevance, sent, first, first_error, evaluated_as_sent, **kwargs
    ):
        """Check an answer without the header, retrying once with the other encoding.

        If the first answer was not evaluated as sent, retry once encoded
        for the other engine. If the retry was, that engine answers now:
        remember it. Otherwise return the first answer, or raise its HTTP
        error: the relevance has a genuine error.

        `sent` is (engine, form value) of the first answer, and
        evaluated_as_sent(answer, engine, value) checks one.

        Returns (result, rejected_retry), where rejected_retry is the retry's
        result when it was made and not used.
        """
        sent_for, value = sent
        if first_error is None and evaluated_as_sent(first, sent_for, value):
            return first, None

        other = (
            RELEVANCE_ENGINE_EXPLORER
            if sent_for == RELEVANCE_ENGINE_WEB_REPORTS
            else RELEVANCE_ENGINE_WEB_REPORTS
        )
        value = self._relevance_value(relevance, other)
        retry, _ = self._try_relevance_form(value, **kwargs)
        if retry is not None:
            # an answer with the header says who answered, without guessing:
            retry_by = self._learn_relevance_engine(retry.request)
            if retry_by == other or (
                retry_by is None and evaluated_as_sent(retry, other, value)
            ):
                self._set_relevance_engine(other)
                return retry, None
        if first_error is not None:
            raise first_error
        return first, retry

    def _post_relevance_json_percent_25xx(self, relevance, **kwargs):
        """Post relevance containing `%25XX` for a JSON answer, with no header yet.

        Web Reports answers it wrongly with no error when encoded once, and a
        JSON answer has no Resource to compare. Until an answer's header says
        which engine answers, while Explorer is assumed, send it as a JSON
        body, which needs no encoding and which only Explorer answers.
        Anything else means Web Reports: encode it twice.
        """
        if self._get_relevance_engine() == RELEVANCE_ENGINE_EXPLORER:
            explorer_unreachable = True
            try:
                result = self._post_relevance_json_body(relevance, **kwargs)
            except (requests.HTTPError, PermissionError):
                result = None
            except requests.RequestException as err:
                # a network error says nothing about which engine answers:
                besapi_logger.debug("JSON body session relevance failed: %s", err)
                result = None
                explorer_unreachable = False
            if result is not None and result.request.status_code == 200:
                if _json_query_answer(result) is not None:
                    if _relevance_engine_answering(result.request):
                        self._learn_relevance_engine(result.request)
                    return result
            besapi_logger.debug("Explorer did not answer, trying Web Reports")
            result, error, _, _, answered_by = self._post_relevance(
                relevance, "json", RELEVANCE_ENGINE_WEB_REPORTS, **kwargs
            )
            if error is not None:
                raise error
            if answered_by is None and explorer_unreachable and _json_answer_ok(result):
                self._set_relevance_engine(RELEVANCE_ENGINE_WEB_REPORTS)
            return result

        result, result_error, _, _, answered_by = self._post_relevance(
            relevance, "json", RELEVANCE_ENGINE_WEB_REPORTS, **kwargs
        )
        if answered_by is not None or (
            result_error is None and _json_answer_ok(result)
        ):
            if result_error is not None:
                raise result_error
            return result
        # Explorer may be back:
        try:
            retry = self._post_relevance_json_body(relevance, **kwargs)
        except (requests.RequestException, PermissionError):
            retry = None
        if retry is not None and retry.request.status_code == 200:
            if _json_answer_ok(retry):
                self._set_relevance_engine(RELEVANCE_ENGINE_EXPLORER)
                return retry
        if result_error is not None:
            raise result_error
        return result

    def session_relevance_json(self, relevance, **kwargs):
        """Get Session Relevance Results in JSON.

        This submits the relevance as form data, asking for a JSON answer.
        Relevance is encoded for the engine that answers, see
        session_relevance_xml().
        """
        relevance = _relevance_text(relevance)
        if _PERCENT_25_HEX.search(relevance) and not self._relevance_engine_header:
            result = self._post_relevance_json_percent_25xx(relevance, **kwargs)
        else:
            result, error, sent_for, value, answered_by = self._post_relevance(
                relevance, "json", **kwargs
            )
            if answered_by is None and "%" in relevance:
                result, _ = self._retry_other_encoding(
                    relevance,
                    (sent_for, value),
                    result,
                    error,
                    lambda answer, _engine, _value: _json_answer_ok(answer),
                    output="json",
                    **kwargs,
                )
            elif error is not None:
                raise error
        answer = json.loads(result.text)
        # NOTE: without the header, only Explorer's JSON answers have
        # `count`, so an answer still tells which engine answered:
        if (
            _relevance_engine_answering(result.request) is None
            and isinstance(answer, dict)
            and "result" in answer
            and "error" not in answer
        ):
            self._set_relevance_engine(
                RELEVANCE_ENGINE_EXPLORER
                if "count" in answer
                else RELEVANCE_ENGINE_WEB_REPORTS
            )
        return answer

    def session_relevance_json_array(self, relevance, **kwargs):
        """Get Session Relevance Results in an array from the JSON return.

        See session_relevance_json().
        """
        result = self.session_relevance_json(relevance, **kwargs)
        return result["result"]

    def session_relevance_json_string(self, relevance, **kwargs):
        """Get Session Relevance Results in a string from the JSON return.

        See session_relevance_json().
        """
        # not sure if the following is needed to handle some cases:
        # relevance = "(it as string) of ( " + relevance + " )"
        rel_result_array = self.session_relevance_json_array(relevance, **kwargs)
        # Ensure each element is converted to a string
        return "\n".join(map(str, rel_result_array))

    def session_relevance_xml(self, relevance, **kwargs):
        """Get Session Relevance Results XML.

        NOTE: BigFix Explorer, which answers when it is reachable, decodes the
        query once, Web Reports twice (issue #30). Relevance is encoded for
        the engine last seen answering, assuming Explorer at first. Every
        answer's header says which engine answered: if that one needed
        another encoding, the query is sent again once, encoded for it.
        Without the header, an answer whose Resource (the text evaluated)
        differs from what was sent is retried once with the other encoding.
        """
        relevance = _relevance_text(relevance)
        result, error, sent_for, value, answered_by = self._post_relevance(
            relevance, **kwargs
        )
        if answered_by is not None or "%" not in relevance:
            if error is not None:
                raise error
            return result

        def evaluated_as_sent(answer, engine, value):
            # NOTE: only the Resource decides, so a genuine error isn't retried
            if answer.request.status_code >= 400:
                return False
            resource = _xml_query_resource(answer)
            return resource is not None and _normalize_resource(
                resource
            ) == _normalize_resource(_relevance_evaluated(value, engine))

        result, rejected_retry = self._retry_other_encoding(
            relevance, (sent_for, value), result, error, evaluated_as_sent, **kwargs
        )
        if rejected_retry is not None:
            resource, error_text = _xml_query_resource_error(result)
            if error_text is None and resource is not None:
                besapi_logger.warning(
                    "Session relevance was evaluated as `%s`, then as `%s`, not as sent: `%s`",
                    resource,
                    _xml_query_resource(rejected_retry),
                    relevance,
                )
        return result

    def session_relevance_array(self, relevance, raise_errors=False, **kwargs):
        """Get Session Relevance Results array.

        Arguments:
            raise_errors: if True, raise ValueError with the server's message
                when the relevance has an error (such as a syntax error),
                instead of returning ["ERROR: <message>"].
                NOTE: the server returns these errors with HTTP 200.
        """
        rel_result = self.session_relevance_xml(relevance, **kwargs)
        # print(rel_result)
        result = []
        try:
            for item in rel_result.besobj.Query.Result.Answer:
                result.append(item.text)
        except AttributeError as err:
            # print(err)
            if "no such child: Answer" in str(err):
                try:
                    error_text = rel_result.besobj.Query.Error.text
                except AttributeError as err2:
                    if "no such child: Error" in str(err2):
                        result.append("<Nothing> Nothing returned, but no error.")
                        besapi_logger.info("Query did not return any results")
                    else:
                        besapi_logger.error("%s\n%s", err2, rel_result.text)
                        result.append("ERROR: " + rel_result.text)
                        raise
                else:
                    if raise_errors:
                        raise ValueError(
                            f"Session relevance error: {error_text}"
                        ) from err
                    result.append("ERROR: " + error_text)
            else:
                besapi_logger.error("%s\n%s", err, rel_result.text)
                result.append("ERROR: " + rel_result.text)
                raise
        return result

    def session_relevance_string(self, relevance, raise_errors=False, **kwargs):
        """Get Session Relevance Results string.

        Arguments:
            raise_errors: see session_relevance_array()
        """
        rel_result_array = self.session_relevance_array(
            "(it as string) of ( " + relevance + " )",
            raise_errors=raise_errors,
            **kwargs,
        )
        return "\n".join(rel_result_array)

    def login(self, timeout=(3, 20)):
        """Do login."""
        if bool(self.last_connected):
            duration_obj = datetime.datetime.now() - self.last_connected
            duration_minutes = duration_obj / datetime.timedelta(minutes=1)
            besapi_logger.info(
                "Connection Time: `%s` - Duration: %d minutes",
                self.last_connected,
                duration_minutes,
            )
            # default timeout is 5 minutes
            # I'm not sure if this is required
            # or if 'requests' would handle this automatically anyway
            # if int(duration_minutes) > 3:
            #     besapi_logger.info("Refreshing Login to prevent timeout.")
            #     self.last_connected = None

        if not bool(self.last_connected):
            result_login = self.get("login", timeout=timeout)
            if not result_login.request.status_code == 200:
                # NOTE: get() sets last_connected before the request, clear it
                # so a failed login is not treated as connected on the next call
                self.last_connected = None
                result_login.request.raise_for_status()
            if result_login.request.status_code == 200:
                # set time of connection
                self.last_connected = datetime.datetime.now()
                # learn again which engine answers session relevance:
                self._relevance_engine = None
                self._relevance_engine_header = None

        # This doesn't work until urllib3 is at least ~v2:
        if self.last_connected:
            try:
                self.session.mount(self.url("upload"), HTTPAdapterBlocksize())
            except Exception:  # pylint: disable=broad-except
                pass

        return bool(self.last_connected)

    def logout(self):
        """Clear session and close it."""
        self.session.cookies.clear()
        self.session.close()

    def set_dashboard_variable_value(
        self, dashboard_name, var_name, var_value, private=False
    ):
        """Set the variable value from a dashboard datastore."""

        dash_var_xml = f"""<BESAPI xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="BESAPI.xsd">
            <DashboardData>
                    <Dashboard>{xml_escape(str(dashboard_name))}</Dashboard>
                    <Name>{xml_escape(str(var_name))}</Name>
                    <IsPrivate>{str(private).lower()}</IsPrivate>
                    <Value>{xml_escape(str(var_value))}</Value>
            </DashboardData>
    </BESAPI>
    """

        return self.post(
            f"dashboardvariable/{dashboard_name}/{var_name}", data=dash_var_xml
        )

    def get_dashboard_variable_value(self, dashboard_name, var_name):
        """Get the variable value from a dashboard datastore."""

        return str(
            self.get(
                f"dashboardvariable/{dashboard_name}/{var_name}"
            ).besobj.DashboardData.Value
        )

    def validate_site_path(self, site_path, check_site_exists=True, raise_error=False):
        """Make sure site_path is valid."""

        if site_path is None:
            if not raise_error:
                return None
            raise ValueError("Site Path is `None` - NoneType Error")
        if str(site_path).strip() == "":
            if not raise_error:
                return None
            raise ValueError("Site Path is empty!")

        # options for valid site prefix: (master must be last, special case)
        site_prefixes = ["external/", "custom/", "operator/", "master"]

        for prefix in site_prefixes:
            if site_path.startswith(prefix):
                if prefix == "master" and prefix != site_path:
                    # Invalid: This error should be raised regardless
                    raise ValueError(
                        f"Site path for master actionsite must be `master` not `{site_path}`"
                    )
                if not check_site_exists:
                    # don't check if site exists first
                    return site_path

                # check site exists first
                site_result = self.get(f"site/{quote_site_path(site_path)}")
                if site_result.request.status_code != 200:
                    besapi_logger.info("Site `%s` does not exist", site_path)
                    if not raise_error:
                        return None

                    raise ValueError(f"Site at path `{site_path}` does not exist!")

                # site_path is valid and exists:
                return site_path

        # Invalid: No valid prefix found
        raise ValueError(
            f"Site Path does not start with a valid prefix! {site_prefixes}"
        )

    def get_current_site_path(self, site_path=None):
        """If site_path is none, get current instance site_path,
        otherwise validate and return provided site_path.
        """

        # use instance site_path context if none provided:
        if site_path is None or str(site_path).strip() == "":
            site_path = self.site_path

        if site_path is None or str(site_path).strip() == "":
            besapi_logger.error("Site Path context not set and Site Path not provided!")
            raise ValueError("Site Path context not set and Site Path not provided!")

        # don't check for site's existence when doing basic get
        return self.validate_site_path(site_path, check_site_exists=False)

    def set_current_site_path(self, site_path):
        """Set current site path context."""

        if self.validate_site_path(site_path):
            self.site_path = site_path
            return self.site_path

        return None

    def import_bes_to_site(self, bes_file_path, site_path=None):
        """Import bes file to site."""

        if not os.access(bes_file_path, os.R_OK):
            besapi_logger.error("%s is not readable", bes_file_path)
            raise FileNotFoundError(f"{bes_file_path} is not readable")

        with open(bes_file_path, "rb") as f:
            content = f.read()

        return self.import_bes_xml_to_site(content, site_path)

    def import_bes_xml_to_site(self, bes_xml, site_path=None):
        """Import BES XML content (str or bytes) to site.

        This avoids writing a temporary .bes file for generated content.

        Returns:
            The RESTResult, or None if the BES XML is not valid. A failed
            import (any status but 2xx) is logged as an error: check
            result.request.status_code.
        """
        if isinstance(bes_xml, str):
            bes_xml = bes_xml.encode("utf-8")

        site_path = self.get_current_site_path(site_path)

        self.validate_site_path(site_path, False, True)

        # validate BES XML contents:
        if not validate_xsd(bes_xml):
            besapi_logger.error("BES XML to import to %s is not valid", site_path)
            return None

        # https://developer.bigfix.com/rest-api/api/import.html
        result = self.post(f"import/{quote_site_path(site_path)}", bes_xml)
        status_code = result.request.status_code
        if not 200 <= status_code < 300:
            besapi_logger.error(
                "Import to %s failed with HTTP %s: %s",
                site_path,
                status_code,
                result.text,
            )
        return result

    def create_site_from_file(self, bes_file_path, site_type="custom"):
        """Create new site."""
        xml_parsed = lxml.etree.parse(bes_file_path)
        new_site_name = xml_parsed.xpath("/BES/CustomSite/Name/text()")[0]

        result_site_path = self.validate_site_path(
            site_type + "/" + new_site_name, True, False
        )

        if result_site_path:
            besapi_logger.warning("Site `%s` already exists", result_site_path)
            return None

        result_site = self.post("sites", lxml.etree.tostring(xml_parsed))

        return result_site

    def get_user(self, user_name):
        """Get a user."""

        result_users = self.get(f"operator/{user_name}")

        if result_users and "Operator does not exist" not in str(result_users):
            return result_users

        besapi_logger.info("User `%s` Not Found!", user_name)

    def create_user_from_file(self, bes_file_path):
        """Create user from XML."""
        xml_parsed = lxml.etree.parse(bes_file_path)
        new_user_name = xml_parsed.xpath("/BESAPI/Operator/Name/text()")[0]
        result_user = self.get_user(new_user_name)

        if result_user:
            besapi_logger.warning("User `%s` Already Exists!", new_user_name)
            return result_user
        besapi_logger.info("Creating User `%s`", new_user_name)
        user_result = self.post("operators", lxml.etree.tostring(xml_parsed))
        besapi_logger.debug("user creation result:\n%s", user_result)

        return self.get_user(new_user_name)

    @staticmethod
    def _computer_path(computer_id):
        """Validate a computer id and build its REST API path."""
        # NOTE: bool is a subclass of int, reject it explicitly
        if isinstance(computer_id, bool) or not str(computer_id).isdigit():
            raise ValueError(f"invalid computer id: `{computer_id}`")
        return f"computer/{int(computer_id)}"

    @classmethod
    def _computer_setting_path(cls, computer_id, setting_name):
        """Validate inputs and build a computer setting REST API path."""
        computer_path = cls._computer_path(computer_id)
        if (
            not isinstance(setting_name, str)
            or not setting_name.strip()
            or "/" in setting_name
        ):
            raise ValueError(f"invalid setting name: `{setting_name}`")
        return f"{computer_path}/setting/{urllib.parse.quote(setting_name, safe='')}"

    @staticmethod
    def _settings_to_dict(result):
        """Convert a ComputerSettings REST result to {name: value}."""
        root = lxml.etree.fromstring(result.text.encode("utf-8"))
        return {
            setting.findtext("Name"): setting.findtext("Value") or ""
            for setting in root.iterfind("ComputerSettings/Setting")
        }

    def get_computer_settings(self, computer_id):
        """Get all client settings of a computer as a dict {name: value}."""
        path = f"{self._computer_path(computer_id)}/settings"
        return self._settings_to_dict(self.get(path))

    def get_computer_setting(self, computer_id, setting_name):
        """Get the value of one client setting of a computer, None if missing."""
        path = self._computer_setting_path(computer_id, setting_name)
        try:
            result = self.get(path)
        except requests.HTTPError as err:
            if err.response is not None and err.response.status_code == 404:
                return None
            raise
        if result.request.status_code == 404:
            return None
        return self._settings_to_dict(result).get(setting_name)

    def set_computer_setting(self, computer_id, setting_name, value):
        """Set a client setting on a computer.

        The root server creates an action to apply the setting, the result
        contains that action.
        """
        path = self._computer_setting_path(computer_id, setting_name)
        root = lxml.etree.Element("BESAPI")
        settings = lxml.etree.SubElement(root, "ComputerSettings")
        setting = lxml.etree.SubElement(settings, "Setting")
        lxml.etree.SubElement(setting, "Name").text = setting_name
        lxml.etree.SubElement(setting, "Value").text = str(value)
        data = lxml.etree.tostring(root, encoding="utf-8", xml_declaration=True)
        besapi_logger.info(
            "Setting `%s` on computer `%s` to `%s`", setting_name, computer_id, value
        )
        return self.post(path, data)

    def get_computergroup(self, group_name, site_path=None):
        """Get computer group resource URI."""

        site_path = self.get_current_site_path(site_path)
        result_groups = self.get(f"computergroups/{quote_site_path(site_path)}")

        for group in result_groups.besobj.ComputerGroup:
            if group_name == str(group.Name):
                besapi_logger.info(
                    "Found Group With Resource: %s", group.attrib["Resource"]
                )
                return group

        besapi_logger.info("Group `%s` Not Found!", group_name)

    def create_group_from_file(self, bes_file_path, site_path=None):
        """Create a new group."""
        site_path = self.get_current_site_path(site_path)
        xml_parsed = lxml.etree.parse(bes_file_path)
        new_group_name = xml_parsed.xpath("/BES/ComputerGroup/Title/text()")[0]

        existing_group = self.get_computergroup(new_group_name, site_path)

        if existing_group is not None:
            besapi_logger.warning("Group `%s` Already Exists!", new_group_name)
            return existing_group

        # print(lxml.etree.tostring(xml_parsed))

        create_group_result = self.post(
            f"computergroups/{quote_site_path(site_path)}",
            lxml.etree.tostring(xml_parsed),
        )

        besapi_logger.debug("group creation result:\n%s", create_group_result)

        return self.get_computergroup(new_group_name, site_path)

    def get_upload(self, file_name, file_hash):
        """
        Check for a specific file upload reference.

        each upload is uniquely identified by sha1 and filename

        - https://developer.bigfix.com/rest-api/api/upload.html
        - https://github.com/jgstew/besapi/issues/3
        """
        if len(file_hash) != 40:
            raise ValueError("Invalid SHA1 Hash! Must be 40 characters!")

        if " " in file_hash or " " in file_name:
            raise ValueError("file name and hash cannot contain spaces")

        if len(file_name) > 0:
            result = self.get(self.url("upload/" + file_hash + "/" + file_name))
        else:
            raise ValueError("No file_name specified. Must be at least one character.")

        if "Upload not found" in result.text:
            besapi_logger.debug("WARNING: Upload not found!")
            return None

        return result

    def upload(self, file_path, file_name=None, file_hash=None):
        """
        Upload a single file.

        https://developer.bigfix.com/rest-api/api/upload.html
        """
        if not os.access(file_path, os.R_OK):
            besapi_logger.error("%s is not readable", file_path)
            raise FileNotFoundError(f"{file_path} is not readable")

        # if file_name not specified, then get it from tail of file_path
        if not file_name:
            file_name = os.path.basename(file_path)

        # files cannot contain spaces:
        if " " in file_name:
            besapi_logger.warning(
                "Replacing spaces with underscores in `%s`", file_name
            )
            file_name = file_name.replace(" ", "_")

        if not file_hash:
            besapi_logger.warning(
                "SHA1 hash of file to be uploaded not provided, calculating it."
            )
            sha1 = hashlib.sha1()
            with open(file_path, "rb") as f:
                while True:
                    # read 64k chunks
                    data = f.read(65536)
                    if not data:
                        break
                    sha1.update(data)
            file_hash = sha1.hexdigest()

        check_upload = None
        if file_hash:
            check_upload = self.get_upload(str(file_name), str(file_hash))

            if check_upload:
                besapi_logger.warning(
                    "Existing Matching Upload Found, Skipping Upload!"
                )
                # return same data as if we had uploaded
                return check_upload

        # Example Header::  Content-Disposition: attachment; filename="file.xml"
        headers = {"Content-Disposition": f'attachment; filename="{file_name}"'}
        besapi_logger.warning(
            "Uploading `%s` to BigFix Server, this could take a while.", file_name
        )
        with open(file_path, "rb") as f:
            return self.post(self.url("upload"), data=f, headers=headers)

    def parse_upload_result_to_prefetch(
        self, result_upload, use_localhost=True, use_https=True
    ):
        """Take a rest response from an upload and parse into prefetch."""
        file_url = str(result_upload.besobj.FileUpload.URL)
        if use_https:
            file_url = file_url.replace("http://", "https://")
        # there are 3 different possibilities for the server FQDN
        # localhost
        # self.rootserver (without port number)
        # the returned value from the upload result
        if use_localhost:
            file_url = replace_text_between(
                file_url, "://", ":" + str(self.rootserver_port), "localhost"
            )

        # get tail of `Name` in FileUpload Result
        file_name = str(result_upload.besobj.FileUpload.Name).rsplit("/", 1)[-1]
        file_size = int(result_upload.besobj.FileUpload.Size)
        file_sha1 = result_upload.besobj.FileUpload.SHA1
        file_sha256 = result_upload.besobj.FileUpload.SHA256
        return f"prefetch {file_name} sha1:{file_sha1} size:{file_size} {file_url} sha256:{file_sha256}"

    def get_content_by_resource(self, resource_url):
        """Get a single content item by resource."""
        # Get Specific Content
        content = None
        try:
            content = self.get(resource_url.replace("http://", "https://"))
        except PermissionError as err:
            besapi_logger.error("Could not export item:")
            besapi_logger.error(err)

        # item_id = int(resource_url.split("/")[-1])
        # site_name = resource_url.split("/")[-2]
        # if site_name == "master":
        #     site_path = site_name
        # else:
        #     site_path = resource_url.split("/")[-3] + "/" + site_name
        return content

    def update_item_from_file(self, file_path, site_path=None):
        """Update an item by name and last modified.

        NOTE: not implemented yet.
        """
        raise NotImplementedError("besapi.update_item_from_file() is not implemented")

        # pylint: disable=unreachable
        # NOTE: work in progress, kept for later, never runs because of the raise
        site_path = self.get_current_site_path(site_path)
        bes_tree = lxml.etree.parse(file_path)

        with open(file_path, "rb") as f:
            content = f.read()
            if not validate_xsd(content):
                besapi_logger.error("%s is not valid", file_path)
                return None

        # get name of first child tag of BES
        # - https://stackoverflow.com/a/3601919/861745
        bes_type = str(bes_tree.xpath("name(/BES/*[1])"))
        bes_title = bes_tree.xpath("/BES/*[1]/Title/text()")[0]
        # get last modification time:
        bes_last_mod = bes_tree.xpath(
            '/BES/*[1]/MIMEField[Name[contains(text(), "x-fixlet-modification-time")]]/Value/text()'
        )[0]
        bes_last_mod_obj = parse_bes_modtime(bes_last_mod)

        print(bes_title)
        print(bes_type)
        print(bes_last_mod)
        print(bes_last_mod_obj)

        return "WORK IN PROGRESS: besapi.update_item_from_file()"

    def save_item_to_besfile(
        self,
        xml_string,
        export_folder="./",
        name_trim=100,
    ):
        """Save an XML string to bes file."""
        item_folder = export_folder
        if not os.path.exists(item_folder):
            os.makedirs(item_folder)

        content_obj = RESTResult.objectify_text(None, xml_string)
        # get first tag in XML that is the Type
        content_type_tag = list(content_obj.__dict__.keys())[0]
        item = content_obj[content_type_tag]
        item_path = item_folder + "/%s.bes" % sanitize_txt(
            item.Title.text[:name_trim],
        )
        item_path = item_path.replace("//", "/")
        with open(
            item_path,
            "wb",
        ) as bes_file:
            bes_file.write(xml_string.encode("utf-8"))
        return item_path

    def export_item_by_resource(
        self,
        content_resource,
        export_folder="./",
        name_trim=100,
        include_item_type_folder=False,
        include_item_id=False,
    ):
        """Export a single item by resource.

        example resources:

         - content_type/site_type/site/id
         - https://localhost:52311/api/content_type/site_type/site/id
        """

        # Get Specific Content
        content = self.get_content_by_resource(content_resource)
        if not content:
            besapi_logger.warning("Content not found")
            return None

        # get first tag in XML that is the Type
        content_type_tag = list(content.besobj.__dict__.keys())[0]
        item_id = int(content_resource.split("/")[-1])
        item = content.besobj[content_type_tag]
        # print(item.__dict__.keys())
        item_folder = export_folder
        if include_item_type_folder:
            item_folder = export_folder + "%s" % sanitize_txt(content_type_tag)
        # print(item_folder)
        if not os.path.exists(item_folder):
            os.makedirs(item_folder)
        item_path = item_folder + "/%s.bes" % sanitize_txt(
            item.Title.text[:name_trim],
        )
        if include_item_id:
            item_path = item_folder + "/%s-%s.bes" % sanitize_txt(
                item_id,
                item.Title.text[:name_trim],
            )
        item_path = item_path.replace("//", "/")
        with open(
            item_path,
            "wb",
        ) as bes_file:
            bes_file.write(content.text.encode("utf-8"))
        return item_path

    def export_site_contents(
        self,
        site_path=None,
        export_folder="./",
        name_trim=100,
        verbose=False,
        include_site_folder=True,
        include_item_ids=True,
    ):
        """Export contents of site.

        Originally here:

        - https://gist.github.com/jgstew/1b2da12af59b71c9f88a
        - https://bigfix.me/fixlet/details/21282
        """
        site_path = self.get_current_site_path(site_path)
        if verbose:
            print("export_site_contents()")
        # Iterate Over All Site Content
        content = self.get(f"site/{quote_site_path(site_path)}/content")
        if verbose:
            print(content)
        if content.request.status_code == 200:
            print(
                "Archiving %d items from %s..." % (content().countchildren(), site_path)
            )

            for item in content().iterchildren():
                if verbose:
                    print(
                        "{%s} (%s) [%s] %s - %s    "
                        % (
                            site_path,
                            item.tag,
                            item.ID,
                            item.Name.text,
                            item.attrib["LastModified"],
                        )
                    )

                # Get Specific Content
                content = self.get_content_by_resource(item.attrib["Resource"])

                if not content:
                    continue

                # Write Content to Disk
                item_folder = export_folder + "%s/%s" % sanitize_txt(
                    site_path, item.tag
                )
                if not include_site_folder:
                    item_folder = export_folder + "%s" % sanitize_txt(item.tag)
                if not os.path.exists(item_folder):
                    os.makedirs(item_folder)

                item_path = export_folder + "%s/%s/%s-%s.bes" % sanitize_txt(
                    site_path,
                    item.tag,
                    item.ID,
                    item.Name.text[:name_trim],
                )
                if not include_item_ids:
                    item_path = export_folder + "%s/%s/%s.bes" % sanitize_txt(
                        site_path,
                        item.tag,
                        item.Name.text[:name_trim],
                    )
                if not include_site_folder:
                    item_path = export_folder + "%s/%s-%s.bes" % sanitize_txt(
                        item.tag,
                        item.ID,
                        item.Name.text[:name_trim],
                    )
                    if not include_item_ids:
                        item_path = export_folder + "%s/%s.bes" % sanitize_txt(
                            item.tag,
                            item.Name.text[:name_trim],
                        )
                with open(
                    item_path,
                    "wb",
                ) as bes_file:
                    bes_file.write(content.text.encode("utf-8"))

    def export_all_sites(
        self, include_external=False, export_folder="./", name_trim=70, verbose=False
    ):
        """Export all bigfix sites to a folder."""
        results_sites = self.get("sites")
        if verbose:
            print(results_sites)
        if results_sites.request.status_code == 200:
            for item in results_sites().iterchildren():
                site_path = item.attrib["Resource"].split("/api/site/", 1)[1]
                if include_external or "external/" not in site_path:
                    print("Exporting Site:", site_path)
                    self.export_site_contents(
                        site_path, export_folder, name_trim, verbose
                    )

    __call__ = login

    def __enter__(self):
        """Log in and return this connection, for use with `with`."""
        self.login()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        """Log out when leaving a `with` block."""
        self.logout()


class RESTResult:
    """BigFix REST API Result Abstraction Class."""

    def __init__(self, request):
        self.request = request
        self.text = request.text
        # computed on first access of `valid`, see the property:
        self._valid = None
        self._besxml = None
        self._besobj = None
        self._besdict = None
        self._besjson = None

        try:
            if self.request.status_code == 403:
                # Error most likely due to not having master operator privs
                # Could also be due to non-master operator not having specific privs
                raise PermissionError(
                    f"\n - HTTP Response Status Code: `403` Forbidden\n - ERROR: `{self.text}`\n - URL: `{self.request.url}`"
                )

            besapi_logger.debug(
                "HTTP Request Status Code `%d` from URL `%s`",
                self.request.status_code,
                self.request.url,
            )
        except AttributeError as err:
            besapi_logger.warning("Error (expected during tests) %s", err)

    @property
    def valid(self):
        """Whether the result is BES XML, validated on first access.

        NOTE: this is lazy since XSD validation of every result is costly,
        and many results (such as JSON queries) are never used as XML.
        """
        if self._valid is None:
            headers = self.request.headers
            # NOTE: membership test, headers may not be a dict in all callers
            content_type = headers["content-type"] if "content-type" in headers else ""
            if content_type == "application/xml":
                self._valid = True
            elif content_type.startswith("application/json"):
                self._valid = False
            elif isinstance(self.text, str):
                self._valid = validate_xsd(self.text.encode("utf-8"))
            else:
                self._valid = validate_xsd(self.text)

            if not self._valid:
                besapi_logger.debug(
                    "INFO: REST API Result does not appear to be XML, this could be expected."
                )
        return self._valid

    @valid.setter
    def valid(self, value):
        self._valid = value

    def __str__(self):
        if self.valid:
            # I think this is needed for python3 compatibility:
            try:
                return self.besxml.decode("utf-8")
            except BaseException:  # pylint: disable=broad-except
                return self.besxml
        else:
            return self.text

    def __call__(self):
        return self.besobj

    @property
    def besxml(self):
        """Property for parsed XML representation."""
        if self.valid and self._besxml is None:
            self._besxml = self.xmlparse_text(self.text)

        return self._besxml

    @property
    def besobj(self):
        """Property for XML object representation."""
        if self.valid and self._besobj is None:
            self._besobj = self.objectify_text(self.text)

        return self._besobj

    @property
    def besdict(self):
        """Property for python dict representation."""
        if self._besdict is None:
            if self.valid:
                self._besdict = elem2dict(lxml.etree.fromstring(self.besxml))
            else:
                self._besdict = {"text": str(self)}

        return self._besdict

    @property
    def besjson(self):
        """Property for JSON representation."""
        if self._besjson is None:
            self._besjson = json.dumps(self.besdict, indent=2)

        return self._besjson

    def validate_xsd(self, doc):
        """Validate results using XML XSDs."""
        # return self._valid if already set
        if isinstance(self._valid, bool):
            return self._valid
        return validate_xsd(doc)

    def xmlparse_text(self, text):
        """Parse response text as XML."""
        if type(text) is str:
            root_xml = lxml.etree.fromstring(text.encode("utf-8"))
        else:
            root_xml = text

        return lxml.etree.tostring(root_xml, encoding="utf-8", xml_declaration=True)

    def objectify_text(self, text):
        """Parse response text as objectified XML."""
        if type(text) is str:
            root_xml = text.encode("utf-8")
        else:
            root_xml = text

        return lxml.objectify.fromstring(root_xml)


def main():
    """If invoked directly, run bescli command loop."""
    # pylint: disable=import-outside-toplevel
    try:
        from bescli import bescli
    except ImportError:
        site.addsitedir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from bescli import bescli
    bescli.main()


if __name__ == "__main__":
    logging.basicConfig()
    main()
