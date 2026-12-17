vfs_include = include_directories('../include')
vfs_protocol_dep = declare_dependency(include_directories : vfs_include)

vfs_client = static_library('vfs_client',
	sources : files('path.c', 'vfs.c'),
	c_args : userspace_c_args,
	include_directories : userspace_runtime_inc,
	dependencies : vfs_protocol_dep,
	pic : false,
	install : false,
)

vfs_dep = declare_dependency(
	dependencies : vfs_protocol_dep,
	link_with : vfs_client,
)
