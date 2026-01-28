// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and Gardener contributors
//
// SPDX-License-Identifier: Apache-2.0

package validation

import (
	"fmt"
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/gardener/gardener-extension-provider-aws/pkg/aws"
)

// SecretKind determines whether the secret is of type infrastructure or dns
type SecretKind string

const (
	// SecretKindInfrastructure denotes an infrastructure secret referenced e.g. in a credentialsBinding
	SecretKindInfrastructure SecretKind = "infrastructure"
	// SecretKindDns denotes a dns secret referenced in the dns section of a shoot spec
	SecretKindDns SecretKind = "dns"
)

var supportedSecretKinds = []string{
	string(SecretKindInfrastructure),
	string(SecretKindDns),
}

var knownKeys = []string{
	aws.AccessKeyID, aws.SecretAccessKey,
	aws.DNSAccessKeyID, aws.DNSSecretAccessKey,
}

var knownDnsKeys = []string{
	aws.Region, aws.DNSRegion,
}

// ValidateCloudProviderSecret checks whether the given secret contains valid AWS credentials
func ValidateCloudProviderSecret(secret *corev1.Secret, fldPath *field.Path, kind SecretKind) field.ErrorList {
	allErrs := field.ErrorList{}
	dataPath := fldPath.Child("data")
	secretRef := fmt.Sprintf("%s/%s", secret.Namespace, secret.Name)

	if !slices.Contains(supportedSecretKinds, string(kind)) {
		return field.ErrorList{
			field.NotSupported(fldPath, kind, supportedSecretKinds),
		}
	}

	// Cloudprovider secrets currently come in two flavours: infrastructure and dns. They differ in
	// the keys used, e.g. "ACCESS_KEY_ID" vs "accessKeyID".

	// First, validate structure (i.e. no unexpected keys are present)
	allowedKeys := sets.New(slices.Concat(knownKeys,knownDnsKeys)...)
	secretKeys := sets.New(slices.Collect(maps.Keys(secret.Data))...)

	unexpectedKeys := secretKeys.Difference(allowedKeys)

	for key := range unexpectedKeys {
		allErrs = append(allErrs, field.Forbidden(dataPath.Key(key),
			fmt.Sprintf("unexpected field %q in secret %s", key, secretRef)))
	}

	// TODO: Could be replaced with sets.Has() with the set we created above
	_, hasStandardAccessKey := secret.Data[aws.AccessKeyID]
	_, hasDNSAccessKey := secret.Data[aws.DNSAccessKeyID]
	_, hasStandardSecretKey := secret.Data[aws.SecretAccessKey]
	_, hasDNSSecretKey := secret.Data[aws.DNSSecretAccessKey]

	// Mixing the different key variants is not allowed
	if hasStandardAccessKey && hasDNSAccessKey {
		allErrs = append(allErrs, field.Invalid(dataPath, "(multiple keys)",
			fmt.Sprintf("cannot have both %q and %q in secret %s", aws.AccessKeyID, aws.DNSAccessKeyID, secretRef)))
	}

	if hasStandardSecretKey && hasDNSSecretKey {
		allErrs = append(allErrs, field.Invalid(dataPath, "(multiple keys)",
			fmt.Sprintf("cannot have both %q and %q in secret %s", aws.SecretAccessKey, aws.DNSSecretAccessKey, secretRef)))
	}

	// Since we do a complete validation of the given secret, check validity of each variation if
	// one of its keys is present.
	if hasStandardAccessKey || hasStandardSecretKey {
		allErrs = append(allErrs, validateRequiredKey(secret, fldPath, aws.AccessKeyID, validateAccessKeyID)...)
		allErrs = append(allErrs, validateRequiredKey(secret, fldPath, aws.SecretAccessKey, validateSecretAccessKey)...)
	}

	if hasDNSAccessKey || hasDNSSecretKey {
		allErrs = append(allErrs, validateRequiredKey(secret, fldPath, aws.DNSAccessKeyID, validateAccessKeyID)...)
		allErrs = append(allErrs, validateRequiredKey(secret, fldPath, aws.DNSSecretAccessKey, validateSecretAccessKey)...)
	}

	if kind == SecretKindDns {
		// For these kinds of secret, there is a third field that contains the region information.
		// Handle this exactly as the other fields
		_, hasStandardRegion := secret.Data[aws.Region]
		_, hasDNSRegion := secret.Data[aws.DNSRegion]

		if hasStandardRegion && hasDNSRegion {
			allErrs = append(allErrs, field.Invalid(dataPath, "(multiple keys)",
				fmt.Sprintf("cannot have both %q and %q in secret %s", aws.Region, aws.DNSRegion, secretRef)))
		}
		if hasStandardRegion {
			allErrs = append(allErrs, validateRequiredKey(secret, fldPath, aws.Region, validateRegion)...)
		}
		if hasDNSRegion {
			allErrs = append(allErrs, validateRequiredKey(secret, fldPath, aws.DNSRegion, validateRegion)...)
		}
	}

	return allErrs
}

// validateRequiredKey makes sure that the given key is present in the secret's data and that it satisfies the given validation function.
func validateRequiredKey(secret *corev1.Secret, fldPath *field.Path, key string, validationFunc validateFunc[string]) field.ErrorList {
	allErrs := field.ErrorList{}
	fld := fldPath.Key(key)
	secretRef := fmt.Sprintf("%s/%s", secret.Namespace, secret.Name)

	val, hasKey := secret.Data[key]

	if !hasKey {
		allErrs = append(allErrs, field.Required(fld, fmt.Sprintf("missing required field %q in secret %s", key, secretRef)))
	} else if len(val) == 0 {
		allErrs = append(allErrs, field.Required(fld, fmt.Sprintf("field %q cannot be empty in secret %s", key, secretRef)))
	} else {
		allErrs = append(allErrs, validationFunc(string(val), fld)...)
	}

	return allErrs
}
