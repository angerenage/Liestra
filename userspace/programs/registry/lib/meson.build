registry_publication_include = include_directories('../include')
registry_protocol_dep = declare_dependency(include_directories : registry_publication_include)

registry_publication = static_library('registry_publication',
	sources : files(
		'registry.c',
		'factory.c',
		'shadow.c',
	),
	c_args : userspace_c_args,
	include_directories : [userspace_inc, registry_publication_include],
	dependencies : userspace_runtime_internal_dep,
	pic : false,
	install : false,
)

registry_publication_dep = declare_dependency(
	include_directories : registry_publication_include,
	link_with : registry_publication,
)
