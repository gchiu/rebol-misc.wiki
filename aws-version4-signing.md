# How to sign AWS requests using version 4

The task is to transform a request like this

    GET /?Param2=value2&Param1=value1 HTTP/1.1
    Host:example.amazonaws.com
    X-Amz-Date:20150830T123600Z

into a signed request like this

    GET /?Param2=value2&Param1=value1 HTTP/1.1
    Host:example.amazonaws.com
    X-Amz-Date:20150830T123600Z
    Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500

We are following the tasks 1 - 4 as per http://docs.aws.amazon.com/general/latest/gr/sigv4_signing.html and using the supplied credentials

    secret-key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
    access-key: "AKIDEXAMPLE"
    scope: "20150830/us-east-1/iam/aws4_request"

## Create the canonical request

	SignedHeaders: copy []

	Make-CanonicalHeaders: function [
		{takes a http header and sorts them, returning as a string}
		req
	][
		clear SignedHeaders
		; collect all the headers
		headers: sort exclude remove split req newline [""]
		CanonicalHeaders: collect [
			for-each header headers [
				keep copy name: copy/part lowercase/part header i: index-of find header ":" i
				take/last name
				append SignedHeaders name
				header: trim/head/tail skip header i
				while [find header "  "][
					replace/all header "  " " "
				]
				keep header
				keep newline
			]
		]
		unspaced CanonicalHeaders
	]

We parse the request, sort them, lowercase the headers and collect them into __SignedHeaders__ so that we have this

    >> make-canonicalheaders req
    == {host:example.amazonaws.com
    x-amz-date:20150830T123600Z
    }