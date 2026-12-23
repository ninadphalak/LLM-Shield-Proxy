"""Minimal Envoy ext_proc betterproto dataclasses for grpclib to maintain < 60 MB RSS.

Written by hand from Envoy's v3 API (envoy/service/ext_proc/v3/external_processor.proto and
envoy/config/core/v3/base.proto), with only the fields the listener reads or sets. A field's
number must be the one in those files: with another number Envoy ignores the field and says
nothing. Every field needs a message class of its own, not betterproto.Message, which cannot be
turned into bytes.
"""

from dataclasses import dataclass
from typing import Dict, List

import betterproto
import grpclib.server


@dataclass(eq=False, repr=False)
class HeaderValueOption(betterproto.Message):
    header: "HeaderValue" = betterproto.message_field(1)
    append_action: "HeaderValueOptionHeaderAppendAction" = betterproto.enum_field(3)


class HeaderValueOptionHeaderAppendAction(betterproto.Enum):
    APPEND_IF_EXISTS_OR_ADD = 0
    ADD_IF_ABSENT = 1
    OVERWRITE_IF_EXISTS_OR_ADD = 2
    OVERWRITE_IF_EXISTS = 3


@dataclass(eq=False, repr=False)
class HeaderValue(betterproto.Message):
    key: str = betterproto.string_field(1)
    value: str = betterproto.string_field(2)
    raw_value: bytes = betterproto.bytes_field(3)


@dataclass(eq=False, repr=False)
class HttpHeaders(betterproto.Message):
    headers: "HeaderMap" = betterproto.message_field(1)
    end_of_stream: bool = betterproto.bool_field(3)


@dataclass(eq=False, repr=False)
class HeaderMap(betterproto.Message):
    headers: List[HeaderValue] = betterproto.message_field(1)


@dataclass(eq=False, repr=False)
class HttpBody(betterproto.Message):
    body: bytes = betterproto.bytes_field(1)
    end_of_stream: bool = betterproto.bool_field(2)


@dataclass(eq=False, repr=False)
class CommonResponse(betterproto.Message):
    status: "CommonResponseStatus" = betterproto.enum_field(1)
    header_mutation: "HeaderMutation" = betterproto.message_field(2)
    body_mutation: "BodyMutation" = betterproto.message_field(3)
    clear_route_cache: bool = betterproto.bool_field(5)


@dataclass(eq=False, repr=False)
class HeaderMutation(betterproto.Message):
    set_headers: List[HeaderValueOption] = betterproto.message_field(1)
    remove_headers: List[str] = betterproto.string_field(2)


@dataclass(eq=False, repr=False)
class BodyMutation(betterproto.Message):
    body: bytes = betterproto.bytes_field(1, group="mutation")
    clear_body: bool = betterproto.bool_field(2, group="mutation")


class CommonResponseStatus(betterproto.Enum):
    CONTINUE = 0
    CONTINUE_AND_REPLACE = 1


@dataclass(eq=False, repr=False)
class ProcessingRequest(betterproto.Message):
    async_mode: bool = betterproto.bool_field(1)

    request_headers: HttpHeaders = betterproto.message_field(2, group="request")
    response_headers: HttpHeaders = betterproto.message_field(3, group="request")
    request_body: HttpBody = betterproto.message_field(4, group="request")
    response_body: HttpBody = betterproto.message_field(5, group="request")
    request_trailers: HttpHeaders = betterproto.message_field(6, group="request")
    response_trailers: HttpHeaders = betterproto.message_field(7, group="request")


@dataclass(eq=False, repr=False)
class ProcessingResponse(betterproto.Message):
    request_headers: "HeadersResponse" = betterproto.message_field(1, group="response")
    response_headers: "HeadersResponse" = betterproto.message_field(2, group="response")
    request_body: "BodyResponse" = betterproto.message_field(3, group="response")
    response_body: "BodyResponse" = betterproto.message_field(4, group="response")
    request_trailers: "TrailersResponse" = betterproto.message_field(5, group="response")
    response_trailers: "TrailersResponse" = betterproto.message_field(6, group="response")
    immediate_response: "ImmediateResponse" = betterproto.message_field(7, group="response")


@dataclass(eq=False, repr=False)
class HeadersResponse(betterproto.Message):
    response: CommonResponse = betterproto.message_field(1)


@dataclass(eq=False, repr=False)
class BodyResponse(betterproto.Message):
    response: CommonResponse = betterproto.message_field(1)


@dataclass(eq=False, repr=False)
class TrailersResponse(betterproto.Message):
    header_mutation: HeaderMutation = betterproto.message_field(1)


@dataclass(eq=False, repr=False)
class HttpStatus(betterproto.Message):
    # envoy.type.v3.HttpStatus: the StatusCode enum's values are the HTTP status numbers, and an
    # int32 has the same bytes as an enum.
    code: int = betterproto.int32_field(1)


@dataclass(eq=False, repr=False)
class ImmediateResponse(betterproto.Message):
    status: HttpStatus = betterproto.message_field(1)
    headers: HeaderMutation = betterproto.message_field(2)
    body: bytes = betterproto.bytes_field(3)
    details: str = betterproto.string_field(5)


class ExternalProcessorBase:
    async def process(self, stream: "grpclib.server.Stream[ProcessingRequest, ProcessingResponse]") -> None:
        raise NotImplementedError()

    def __mapping__(self) -> Dict[str, grpclib.const.Handler]:
        return {
            "/envoy.service.ext_proc.v3.ExternalProcessor/Process": grpclib.const.Handler(
                self.process,
                grpclib.const.Cardinality.STREAM_STREAM,
                ProcessingRequest,
                ProcessingResponse,
            ),
        }
