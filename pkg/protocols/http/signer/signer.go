package signer

import (
	"context"
	"errors"
	"net/http"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// An Argument that can be passed to Signer
type SignerArg string

type Signer interface {
	SignHTTP(ctx context.Context, request *http.Request) error
}

type SignerArgs interface {
	Validate() error
}

func NewSigner(args SignerArgs) (signer Signer, err error) {
	switch signerArgs := args.(type) {
	case *AWSOptions:
		if signerArgs == nil {
			return nil, errors.New("aws signer options cannot be nil")
		}
		hasID := signerArgs.AwsID != ""
		hasSecret := signerArgs.AwsSecretToken != ""
		if hasID != hasSecret {
			return nil, errors.New("both aws-id and aws-secret must be provided for static AWS credentials")
		}
		var awsSigner *AWSSigner
		if hasID {
			awsSigner, err = NewAwsSigner(signerArgs)
		} else {
			awsSigner, err = NewAwsSignerFromConfig(signerArgs)
		}
		if err != nil {
			return nil, err
		}
		return awsSigner, nil
	default:
		return nil, errors.New("unknown signature arguments type")
	}
}

// GetCtxWithArgs creates and returns context with signature args
func GetCtxWithArgs(maps ...map[string]interface{}) context.Context {
	var region, service string
	for _, v := range maps {
		for key, val := range v {
			if key == "region" && region == "" {
				region = types.ToString(val)
			}
			if key == "service" && service == "" {
				service = types.ToString(val)
			}
		}
	}
	// type ctxkey string
	ctx := context.WithValue(context.Background(), SignerArg("service"), service)
	return context.WithValue(ctx, SignerArg("region"), region)
}
