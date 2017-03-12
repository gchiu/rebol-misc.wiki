# How to sign AWS requests using version 4

The task is to transform a __request__ like this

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

## Task-1 Create the canonical request

http://docs.aws.amazon.com/general/latest/gr/sigv4-create-canonical-request.html

	SignedHeaders: copy []

	Make-CanonicalHeaders: function [
		{takes a http request and sorts the header, returning it as a string}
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

We parse the request, sort them, lowercase the headers, remove any extraneous spaces and collect them into __SignedHeaders__ so that we have this

    >> make-canonicalheaders request
    == {host:example.amazonaws.com
    x-amz-date:20150830T123600Z
    }

We'll need this ability shortly.

    lc-bin: function [
		{takes a binary and returns a text version in lowercase}
		b [binary!]
	][
		r: lowercase form b
		take/last r
		remove/part r 2
		r
	]

	lc-hash: function [
		{returns a lowercase string of the sha256 of s}
		s [binary! string!]
	][
		lc-bin sha256 s
	]

    Make-Canonical-Request: function [req body][
		CanonicalQueryString: CanonicalURI: _
		CanonicalRequest: collect [
			parse req [copy method to space (keep method keep newline)
				any space thru "?" copy CanonicalQueryString to space
			]
			parse req [thru "host:" copy host to newline
				(
					if not blank? host [
						parse host [thru "/" copy CanonicalURI to ["?" | to end] ]
						if blank? CanonicalURI [ CanonicalURI: copy "/"]
						keep join-of CanonicalURI newline
					]
				)
			]
			keep either blank? CanonicalQueryString [newline][
				join-of unsplit sort-query-string CanonicalQueryString "&" newline
			]
			keep Make-CanonicalHeaders req 
			keep newline
			keep unsplit SignedHeaders ";"
			keep newline
			keep lc-hash body
		]
		return unspaced CanonicalRequest
	]

and on the request we get this:

    creq: make-canonical-request request ""
    =={GET
    /
    Param1=value1&Param2=value2
    host:example.amazonaws.com
    x-amz-date:20150830T123600Z

    host;x-amz-date
    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855}

and the hash of __creq__ is:

    >> lc-hash creq
    == {816cd5b414d056048ba4f7c5386d6e0533120fb1fcfa93762cf0fc39e2cf19e0}

We need this hash when we create the string to sign.

## Task-2 Create the String to Sign

http://docs.aws.amazon.com/general/latest/gr/sigv4-create-string-to-sign.html

	StringToSign: function [scope request body][
		either parse request [thru "x-amz-date:" any space copy date [to newline | to end] to end][
			unspaced [
				"AWS4-HMAC-SHA256" newline
				date newline
				scope newline
				lc-hash Make-Canonical-Request request body	
			]
		][
			print "Error computing Sts"
			return _
		]
	]

    >> sts: StringToSign scope request ""
	== {AWS4-HMAC-SHA256
	20150830T123600Z
	20150830/us-east-1/service/aws4_request
	816cd5b414d056048ba4f7c5386d6e0533120fb1fcfa93762cf0fc39e2cf19e0}

## Task-3 Calculate the Signature for AWS Signature Version 4

http://docs.aws.amazon.com/general/latest/gr/sigv4-calculate-signature.html

    getSignatureKey: func [key dateStamp regionName serviceName][
        kSecret: to binary! join-of "AWS4" key
        kDate: hmac-sha256 kSecret to-binary dateStamp
        kRegion: hmac-sha256 kDate to-binary regionName kDate
        kService: hmac-sha256 kRegion to-binary serviceName
        kSigning: hmac-sha256 kService to-binary "aws4_request" 
    ]

    >> signingkey: getSignatureKey secret "20150830" "us-east-1" "service"
    == #{938127B5336810DDB6A5D6AF445FCAC9E371F9ED418ED386B022AED82901BE75}

Now that we have our signing key, we need to sign our stringtosign (__sts__), and we need the lowercase text version

    >> signature: lc-bin hmac-sha256 signingkey to-binary sts
    == {b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500} 

Note that we now have the same signature as in the signed request example above.

## Task-4 Add the Signing Information to the Request

http://docs.aws.amazon.com/general/latest/gr/sigv4-add-signature-to-request.html

    unsplit: function [ 
        {takes a block and builds it back into a string combining using param}
        b [block!] param [string!]
    ][
        result: unspaced collect [ 
	    for-each a b [ 
	        keep ajoin [a param ]
	    ]
        ]
        loop length param [ take/last result]
        result
    ]

    Make-Authorization: func [req body scope access secret dateStamp regionName service][
        signingkey: getSignatureKey secret dateStamp regionName service
        sts: StringToSign scope req body
        signature: hmac-sha256 signingkey to binary! sts
        Authorization: unspaced [
                "Authorization: "
                "AWS4-HMAC-SHA256 "
                "Credential=" access "/" scope ", SignedHeaders=" unsplit SignedHeaders ";" ", "
                "Signature=" lc-bin signature
        ]
        unspaced [req newline Authorization]
    ]

and finally we can now turn our request into a signed one which matches the one that Amazon requires.

    signed-request: Make-Authorization request "" scope access-key secret-key "20150830" "us-east-1" "service"
    == {GET /?Param2=value2&Param1=value1 HTTP/1.1
    Host:example.amazonaws.com
    X-Amz-Date:20150830T123600Z
    Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500}

Note that I've omitted some steps such as url-encoding parameters as I am expecting that your request should have been properly url-encoded before being signed.