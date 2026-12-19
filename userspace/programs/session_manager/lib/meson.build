session_manager_include = include_directories('../include')

session_manager_protocol_dep = declare_dependency(
	include_directories : session_manager_include
)

session_manager_client = static_library('session_manager_client',
	sources : files('session_manager.c'),
	c_args : userspace_c_args,
	include_directories : [userspace_runtime_inc, session_manager_include],
	pic : false,
	install : false,
)

session_manager_dep = declare_dependency(
	include_directories : session_manager_include,
	link_with : session_manager_client,
)
