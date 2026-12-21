import { useMemo } from "react";
import {
  TopologyService,
  TopologyServiceMinimal,
  TopologyApplication,
  TopologyApplicationMinimal,
} from "@/app/(keep)/topology-v2/model";
import { AutocompleteInput } from "@/components/ui";
import { MagnifyingGlassIcon } from "@heroicons/react/24/solid";
import { getResourceName } from "@/app/(keep)/topology-v2/lib/resource-state";
import {
  AutocompleteInputProps,
  Option,
} from "@/components/ui/AutocompleteInput";

type BaseProps = {
  /** Services to suggest; the caller decides the scope. */
  topologyServices?: TopologyService[];
  excludeServiceIds?: string[];
};

type WithApplications = BaseProps &
  Omit<
    AutocompleteInputProps<TopologyServiceMinimal | TopologyApplicationMinimal>,
    "options" | "getId"
  > & {
    includeApplications: true;
    applications: TopologyApplication[];
  };

type WithoutApplications = BaseProps &
  Omit<AutocompleteInputProps<TopologyServiceMinimal>, "options" | "getId"> & {
    includeApplications: false;
    applications?: undefined;
  };

type TopologySearchAutocompleteProps = WithApplications | WithoutApplications;

export function TopologySearchAutocomplete({
  includeApplications,
  topologyServices,
  applications,
  excludeServiceIds,
  onSelect,
  ...props
}: Omit<TopologySearchAutocompleteProps, "options">) {
  const searchOptions = useMemo(() => {
    const serviceOptions =
      topologyServices
        ?.filter(
          (service) =>
            service.service && !excludeServiceIds?.includes(service.service)
        )
        .map((service) => ({
          label: getResourceName(service),
          value: {
            id: service.id,
            name: getResourceName(service),
            service: service.service,
          },
        })) || [];
    if (!includeApplications) {
      return serviceOptions;
    }
    const applicationOptions = (applications ?? []).map((application) => ({
      label: application.name,
      value: application,
    }));
    return [...serviceOptions, ...applicationOptions];
  }, [topologyServices, includeApplications, applications, excludeServiceIds]);

  if (includeApplications) {
    return (
      <AutocompleteInput<TopologyServiceMinimal | TopologyApplication>
        icon={MagnifyingGlassIcon}
        options={searchOptions}
        getId={(option) => {
          return option.value.id.toString();
        }}
        onSelect={(option) => {
          // Type guard to check if the option is a TopologyServiceMinimal
          if ("service" in option.value) {
            onSelect(option as Option<TopologyServiceMinimal>);
          } else {
            // TODO: Fix type
            // @ts-ignore
            onSelect(option as Option<TopologyApplicationMinimal>);
          }
        }}
        {...props}
      />
    );
  }

  return (
    <AutocompleteInput<TopologyServiceMinimal>
      icon={MagnifyingGlassIcon}
      options={searchOptions as Option<TopologyServiceMinimal>[]}
      getId={(option) => {
        return option.value.service;
      }}
      onSelect={(option) => {
        onSelect(option as Option<TopologyServiceMinimal>);
      }}
      {...props}
    />
  );
}
