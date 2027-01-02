package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/kube"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// ReplaceKubernetesCluster takes what the operator in a cluster tells.
func (s *Server) ReplaceKubernetesCluster(ctx context.Context, r api.ReplaceKubernetesClusterRequestObject) (api.ReplaceKubernetesClusterResponseObject, error) {
	c := from(ctx)
	k, ok := model.ClusterNamed(s.engine.View(), r.Cluster)
	if !ok {
		return nil, fail(http.StatusNotFound, "%s", sentence(kube.ErrNotFound.Error()))
	}
	// An operator of one cluster must not speak for another.
	if u := model.Str(k.User); u != "" && u != c.Name && c.Name != rootUser {
		return nil, fail(http.StatusForbidden, "Only the user %s may fill this cluster", u)
	}
	out, changed, err := s.Kube.Replace(ctx, r.Cluster, *r.Body)
	if errors.Is(err, kube.ErrNotFound) {
		return nil, fail(http.StatusNotFound, "%s", sentence(err.Error()))
	} else if err != nil {
		return nil, fail(http.StatusUnprocessableEntity, "%s", sentence(err.Error()))
	}
	if changed {
		c.detail = fmt.Sprintf("%s, %d routes, %d certificates", r.Cluster, len(model.List(r.Body.Routes)), len(model.List(r.Body.Certificates)))
	}
	return api.ReplaceKubernetesCluster200JSONResponse(out), nil
}

// GetKubernetesClusters tells what runs in the clusters.
func (s *Server) GetKubernetesClusters(context.Context, api.GetKubernetesClustersRequestObject) (api.GetKubernetesClustersResponseObject, error) {
	return api.GetKubernetesClusters200JSONResponse(s.Kube.Status(s.engine.View())), nil
}
